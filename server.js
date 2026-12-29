const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const crypto = require('crypto');
const webpush = require('web-push');
const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL is required');
}
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  throw new Error('SESSION_SECRET must be at least 32 characters');
}
if (!process.env.ADMIN_USERNAME || !process.env.ADMIN_PASSWORD) {
  throw new Error('Admin credentials are required');
}
if (process.env.ADMIN_PASSWORD.length < 12) {
  throw new Error('ADMIN_PASSWORD must be at least 12 characters');
}
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: false
});

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: true }));
app.set('trust proxy', 1);
app.use(session({
  store: new PgSession({
    pool,
    createTableIfMissing: true
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    maxAge: 24 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: true,
  legacyHeaders: false
});

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS admins (
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS products (
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      name_en TEXT DEFAULT '',
      price NUMERIC(10,2) NOT NULL,
      category TEXT DEFAULT '',
      image TEXT DEFAULT '',
      active INTEGER DEFAULT 1,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS orders (
      id SERIAL PRIMARY KEY,
      customer_name TEXT NOT NULL,
      phone TEXT NOT NULL,
      address TEXT NOT NULL,
      village TEXT DEFAULT '',
      total NUMERIC(10,2) NOT NULL,
      delivery_fee NUMERIC(10,2) NOT NULL,
      status TEXT DEFAULT 'नया',
      payment_method TEXT DEFAULT 'Cash on Delivery',
      tracking_token TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS app_settings (
      setting_key TEXT PRIMARY KEY,
      setting_value TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS order_items (
      id SERIAL PRIMARY KEY,
      order_id INTEGER REFERENCES orders(id) ON DELETE CASCADE,
      product_id INTEGER REFERENCES products(id),
      product_name TEXT NOT NULL,
      price NUMERIC(10,2) NOT NULL,
      quantity INTEGER NOT NULL,
      cost_price NUMERIC(10,2) DEFAULT 0
    );

    CREATE TABLE IF NOT EXISTS push_subscriptions (
      id SERIAL PRIMARY KEY,
      subscription JSONB NOT NULL,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS push_vapid_keys (
      id INTEGER PRIMARY KEY,
      public_key TEXT NOT NULL,
      private_key TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS storefront_promotions (
      id SERIAL PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('offer','featured')),
      title TEXT NOT NULL,
      description TEXT DEFAULT '',
      product_id INTEGER,
      image_url TEXT DEFAULT '',
      active BOOLEAN DEFAULT TRUE,
      starts_at DATE,
      ends_at DATE,
      sort_order INTEGER DEFAULT 0,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    );
  `);

  // पहले से मौजूद सभी ऑर्डर परीक्षण के हैं। उनकी IDs को एक बार सीमा में सुरक्षित करें;
  // आगे बनने वाले नए ऑर्डर ही वास्तविक बिक्री/मुनाफे में गिने जाएँगे।
  await pool.query(`
    INSERT INTO app_settings (setting_key, setting_value)
    SELECT 'test_orders_through_id', COALESCE(MAX(id), 0)::text FROM orders
    ON CONFLICT (setting_key) DO NOTHING
  `);

  // Referral attribution: nullable column, existing orders remain unchanged.
  await pool.query(`
    ALTER TABLE orders
      ADD COLUMN IF NOT EXISTS referred_by_code TEXT
  `);
  await pool.query(`
    CREATE INDEX IF NOT EXISTS idx_orders_referred_by_code
    ON orders (referred_by_code)
    WHERE referred_by_code IS NOT NULL AND referred_by_code <> ''
  `);

  // पुराने storefront_promotions टेबल का सुरक्षित schema upgrade.
  // CREATE TABLE IF NOT EXISTS मौजूदा टेबल में नए कॉलम नहीं जोड़ता।
  // पुराने टेबल में id पर SERIAL/IDENTITY default नहीं था; नया ऑफर सेव करते समय id NULL हो रहा था।
  // अलग sequence जोड़कर मौजूदा IDs सुरक्षित रखते हुए auto-increment ठीक करें।
  await pool.query(`
    CREATE SEQUENCE IF NOT EXISTS storefront_promotions_id_seq;
    ALTER SEQUENCE storefront_promotions_id_seq
      OWNED BY storefront_promotions.id;
    ALTER TABLE storefront_promotions
      ALTER COLUMN id SET DEFAULT nextval('storefront_promotions_id_seq');
    SELECT setval(
      'storefront_promotions_id_seq',
      COALESCE((SELECT MAX(id) FROM storefront_promotions), 0) + 1,
      false
    );
  `);

  await pool.query(`
    ALTER TABLE storefront_promotions
      ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'offer',
      ADD COLUMN IF NOT EXISTS title TEXT NOT NULL DEFAULT '',
      ADD COLUMN IF NOT EXISTS description TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS product_id INTEGER,
      ADD COLUMN IF NOT EXISTS product_name TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS regular_price NUMERIC(10,2),
      ADD COLUMN IF NOT EXISTS offer_price NUMERIC(10,2),
      ADD COLUMN IF NOT EXISTS image_url TEXT DEFAULT '',
      ADD COLUMN IF NOT EXISTS active BOOLEAN DEFAULT TRUE,
      ADD COLUMN IF NOT EXISTS starts_at DATE,
      ADD COLUMN IF NOT EXISTS ends_at DATE,
      ADD COLUMN IF NOT EXISTS sort_order INTEGER DEFAULT 0,
      ADD COLUMN IF NOT EXISTS created_at TIMESTAMPTZ DEFAULT NOW(),
      ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()
  `);

  // पुराने डेटाबेस में id पर लगी singleton CHECK पाबंदी कई ऑफर सेव होने से रोकती है।
  // केवल यही पुरानी पाबंदी हटाएँ; किसी ऑफर/ऑर्डर/स्टॉक रिकॉर्ड को नहीं बदलें।
  await pool.query(`
    ALTER TABLE storefront_promotions
    DROP CONSTRAINT IF EXISTS storefront_promotions_id_check
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS payment_method TEXT DEFAULT 'Cash on Delivery'
  `);
  await pool.query(`
    ALTER TABLE products
    ADD COLUMN IF NOT EXISTS stock INTEGER DEFAULT 0
  `);

  await pool.query(`
    ALTER TABLE products
    ADD COLUMN IF NOT EXISTS cost_price NUMERIC(10,2) DEFAULT 0
  `);

  await pool.query(`
    ALTER TABLE order_items
    ADD COLUMN IF NOT EXISTS cost_price NUMERIC(10,2) DEFAULT 0
  `);

  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW(),
    ADD COLUMN IF NOT EXISTS tracking_token TEXT
  `);

  await pool.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS orders_tracking_token_unique
    ON orders (tracking_token) WHERE tracking_token IS NOT NULL
  `);

  const hash = await bcrypt.hash(
    process.env.ADMIN_PASSWORD,
    12
  );

  await pool.query(
    `INSERT INTO admins (username, password_hash)
     VALUES ($1, $2)
     ON CONFLICT (username)
     DO UPDATE SET password_hash = EXCLUDED.password_hash`,
    [process.env.ADMIN_USERNAME, hash]
  );

  const savedKeys = await pool.query(
    'SELECT public_key, private_key FROM push_vapid_keys WHERE id = 1'
  );

  let vapidKeys;

  if (savedKeys.rows.length === 0) {
    vapidKeys = webpush.generateVAPIDKeys();

    await pool.query(
      `INSERT INTO push_vapid_keys
       (id, public_key, private_key)
       VALUES (1, $1, $2)`,
      [vapidKeys.publicKey, vapidKeys.privateKey]
    );
  } else {
    vapidKeys = {
      publicKey: savedKeys.rows[0].public_key,
      privateKey: savedKeys.rows[0].private_key
    };
  }

  webpush.setVapidDetails(
    'https://jay-enterprises.in',
    vapidKeys.publicKey,
    vapidKeys.privateKey
  );
}

function requireAdmin(req, res, next) {
  if (!req.session || !req.session.adminId) {
    return res.status(401).json({
      error: 'कृपया पहले लॉगिन करें'
    });
  }

  next();
}

async function sendPushToAdmins(orderId) {
  const result = await pool.query(
    'SELECT id, subscription FROM push_subscriptions'
  );

  for (const row of result.rows) {
    try {
      await webpush.sendNotification(
        row.subscription,
        JSON.stringify({
          title: 'जय इंटरप्राइजेस',
          body: `नया ऑर्डर आया है! ऑर्डर नंबर: ${orderId}`
        })
      );
    } catch (error) {
      console.error('Push notification error:', error.statusCode || error.message);

      if (error.statusCode === 404 || error.statusCode === 410) {
        await pool.query(
          'DELETE FROM push_subscriptions WHERE id = $1',
          [row.id]
        );
      }
    }
  }
}
app.get('/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ status: 'ok', database: 'connected' });
  } catch (error) {
    res.status(500).json({ status: 'error', database: 'disconnected' });
  }
});


// ग्राहक पोर्टल के लिए चालू ऑफर और विशेष प्रोडक्ट (एक से अधिक)
app.get('/api/promotions', async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT sp.id, sp.kind, sp.title, sp.description, sp.product_id,
             sp.product_name AS manual_product_name,
             sp.regular_price, sp.offer_price,
             CASE
               WHEN COALESCE(sp.regular_price, p.price, 0) > 0
                AND COALESCE(sp.offer_price, 0) > 0
                AND COALESCE(sp.offer_price, 0) < COALESCE(sp.regular_price, p.price, 0)
               THEN ROUND((1 - (sp.offer_price / COALESCE(sp.regular_price, p.price))) * 100)::int
               ELSE 0
             END AS discount_percent,
             COALESCE(NULLIF(sp.image_url, ''), p.image, '') AS image_url, sp.starts_at, sp.ends_at, sp.sort_order,
             COALESCE(NULLIF(sp.product_name, ''), p.name) AS product_name,
             p.name_en AS product_name_en,
             COALESCE(sp.regular_price, p.price) AS display_regular_price,
             p.price AS product_price, p.image AS product_image,
             p.stock AS product_stock,
             (p.id IS NOT NULL AND p.active = 1 AND COALESCE(p.stock, 0) > 0) AS can_add_to_cart
      FROM storefront_promotions sp
      LEFT JOIN products p ON p.id = sp.product_id AND p.active = 1
      WHERE sp.active = TRUE
        AND (sp.starts_at IS NULL OR sp.starts_at <= CURRENT_DATE)
        AND (sp.ends_at IS NULL OR sp.ends_at >= CURRENT_DATE)
      ORDER BY sp.kind, sp.sort_order, sp.id DESC
    `);
    res.json(result.rows);
  } catch (error) {
    console.error('Promotions load failed:', error);
    res.status(500).json({ error: 'ऑफर लोड नहीं हो सके' });
  }
});

app.get('/api/admin/promotions', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT sp.*, p.name AS linked_product_name,
             p.price AS linked_product_price, p.image AS linked_product_image,
             p.stock AS linked_product_stock
      FROM storefront_promotions sp
      LEFT JOIN products p ON p.id = sp.product_id
      ORDER BY sp.kind, sp.sort_order, sp.id DESC
    `);
    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'ऑफर सूची नहीं मिली' });
  }
});

app.post('/api/admin/promotions', requireAdmin, async (req, res) => {
  try {
    const b = req.body || {};
    const id = Number(b.id || 0);
    const kind = String(b.kind || 'offer');
    const title = String(b.title || '').trim().slice(0, 120);
    const description = String(b.description || '').trim().slice(0, 600);
    const productId = b.product_id ? Number(b.product_id) : null;
    let productName = String(b.product_name || '').trim().slice(0, 120);
    let regularPrice = b.regular_price === '' || b.regular_price == null ? null : Number(b.regular_price);
    const offerPrice = b.offer_price === '' || b.offer_price == null ? null : Number(b.offer_price);
    let imageUrl = String(b.image_url || '').trim().slice(0, 1000);
    const active = b.active !== false;
    const startsAt = b.starts_at || null;
    const endsAt = b.ends_at || null;
    const sortOrder = Number.isFinite(Number(b.sort_order)) ? Number(b.sort_order) : 0;

    if (!['offer','featured'].includes(kind)) return res.status(400).json({error:'गलत प्रकार'});
    if (!title) return res.status(400).json({error:'शीर्षक लिखें'});
    if (productId && (!Number.isInteger(productId) || productId < 1)) return res.status(400).json({error:'सही सामान चुनें'});
    if (startsAt && endsAt && startsAt > endsAt) return res.status(400).json({error:'शुरुआती तारीख अंतिम तारीख से बाद की नहीं हो सकती'});
    if (regularPrice !== null && (!Number.isFinite(regularPrice) || regularPrice < 0)) return res.status(400).json({error:'सही सामान्य कीमत भरें'});
    if (offerPrice !== null && (!Number.isFinite(offerPrice) || offerPrice < 0)) return res.status(400).json({error:'सही ऑफर कीमत भरें'});
    if (regularPrice !== null && offerPrice !== null && offerPrice >= regularPrice) return res.status(400).json({error:'ऑफर कीमत सामान्य कीमत से कम होनी चाहिए'});

    if (productId) {
      const p = await pool.query(
        'SELECT id, name, price, image FROM products WHERE id=$1 AND active=1',
        [productId]
      );
      if (!p.rowCount) return res.status(400).json({error:'चुना हुआ सामान उपलब्ध नहीं है'});
      productName = p.rows[0].name;
      if (regularPrice === null) regularPrice = Number(p.rows[0].price);
      if (!imageUrl) imageUrl = p.rows[0].image || '';
    }

    let result;
    const values = [kind,title,description,productId,productName,regularPrice,offerPrice,imageUrl,active,startsAt,endsAt,sortOrder];
    if (id) {
      result = await pool.query(`UPDATE storefront_promotions
        SET kind=$1,title=$2,description=$3,product_id=$4,product_name=$5,
            regular_price=$6,offer_price=$7,image_url=$8,active=$9,
            starts_at=$10,ends_at=$11,sort_order=$12,updated_at=NOW()
        WHERE id=$13 RETURNING *`,
        [...values,id]);
      if (!result.rowCount) return res.status(404).json({error:'यह ऑफर नहीं मिला'});
    } else {
      result = await pool.query(`INSERT INTO storefront_promotions
        (kind,title,description,product_id,product_name,regular_price,offer_price,image_url,active,starts_at,ends_at,sort_order)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
        values);
    }
    res.json({message:'जानकारी सेव हो गई',promotion:result.rows[0]});
  } catch (error) {
    console.error('Promotion save failed:', error);
    res.status(500).json({error:'जानकारी सेव नहीं हो सकी'});
  }
});

app.delete('/api/admin/promotions/:id', requireAdmin, async (req, res) => {
  try {
    const id = Number(req.params.id);
    if (!Number.isInteger(id) || id < 1) return res.status(400).json({error:'गलत ID'});
    const result = await pool.query('DELETE FROM storefront_promotions WHERE id=$1 RETURNING id',[id]);
    if (!result.rowCount) return res.status(404).json({error:'ऑफर नहीं मिला'});
    res.json({message:'हटा दिया गया'});
  } catch (error) {
    console.error(error);
    res.status(500).json({error:'हटाया नहीं जा सका'});
  }
});

// ग्राहक होम पेज: वास्तविक ऑर्डर डेटा पर आधारित लोकप्रिय सामान (एडमिन API से अलग)
app.get('/api/products/popular', async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT p.id, p.name, p.name_en,
             COALESCE(promo.offer_price, p.price) AS price,
             p.price AS regular_price,
             CASE WHEN promo.offer_price IS NOT NULL AND p.price > 0
               THEN ROUND((1 - (promo.offer_price / p.price)) * 100)::int ELSE 0 END AS discount_percent,
             p.category, p.image, p.active, p.stock,
             COALESCE(SUM(oi.quantity), 0)::int AS sold_quantity
      FROM products p
      JOIN order_items oi ON oi.product_id = p.id
      JOIN orders o ON o.id = oi.order_id
      LEFT JOIN LATERAL (
        SELECT sp.offer_price
        FROM storefront_promotions sp
        WHERE sp.product_id = p.id AND sp.active = TRUE
          AND sp.offer_price IS NOT NULL AND sp.offer_price >= 0
          AND sp.offer_price < p.price
          AND (sp.starts_at IS NULL OR sp.starts_at <= CURRENT_DATE)
          AND (sp.ends_at IS NULL OR sp.ends_at >= CURRENT_DATE)
        ORDER BY sp.offer_price ASC, sp.sort_order ASC, sp.id DESC
        LIMIT 1
      ) promo ON TRUE
      WHERE p.active = 1 AND p.stock > 0 AND BTRIM(o.status) != 'रद्द'
        AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
      GROUP BY p.id, promo.offer_price
      HAVING COALESCE(SUM(oi.quantity), 0) > 0
      ORDER BY sold_quantity DESC, p.id DESC
      LIMIT 8
    `);
    res.json(result.rows);
  } catch (error) {
    console.error('Popular products error:', error.message);
    res.status(500).json({ error: 'लोकप्रिय सामान लोड नहीं हो सके' });
  }
});

app.get('/api/products', async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT p.id, p.name, p.name_en,
             COALESCE(promo.offer_price, p.price) AS price,
             p.price AS regular_price,
             CASE WHEN promo.offer_price IS NOT NULL AND p.price > 0
               THEN ROUND((1 - (promo.offer_price / p.price)) * 100)::int ELSE 0 END AS discount_percent,
             p.category, p.image, p.active, p.stock
      FROM products p
      LEFT JOIN LATERAL (
        SELECT sp.offer_price
        FROM storefront_promotions sp
        WHERE sp.product_id = p.id AND sp.active = TRUE
          AND sp.offer_price IS NOT NULL AND sp.offer_price >= 0
          AND sp.offer_price < p.price
          AND (sp.starts_at IS NULL OR sp.starts_at <= CURRENT_DATE)
          AND (sp.ends_at IS NULL OR sp.ends_at >= CURRENT_DATE)
        ORDER BY sp.offer_price ASC, sp.sort_order ASC, sp.id DESC
        LIMIT 1
      ) promo ON TRUE
      ORDER BY p.id DESC
    `);
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: 'सामान लोड नहीं हो सका' });
  }
});

app.post('/api/orders', async (req, res) => {
  const {
  customer_name,
  phone,
  address,
  village,
  items,
  payment_method = 'Cash on Delivery',
  referral_code = ''
} = req.body;
const referredByCode = String(referral_code || '').trim().toUpperCase().slice(0, 40);

const allowedPaymentMethods = ['Cash on Delivery', 'UPI on Delivery'];

if (!allowedPaymentMethods.includes(payment_method)) {
  return res.status(400).json({
    error: 'कृपया नकद या डिलीवरी पर UPI भुगतान चुनें'
  });
}

  if (!customer_name || !phone || !address || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'कृपया सभी जरूरी जानकारी भरें' });
  }

 const client = await pool.connect();

  try {
    await client.query('BEGIN');

    let total = 0;
    const verifiedItems = [];

    for (const item of items) {
      const productId = Number(item.product_id);
      const quantity = Number(item.quantity);

      if (!Number.isInteger(productId) || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) {
        throw new Error('गलत सामान या मात्रा');
      }

      const product = await client.query(`
        SELECT p.id, p.name, COALESCE(promo.offer_price, p.price) AS price,
               p.stock, p.cost_price
        FROM products p
        LEFT JOIN LATERAL (
          SELECT sp.offer_price
          FROM storefront_promotions sp
          WHERE sp.product_id = p.id AND sp.active = TRUE
            AND sp.offer_price IS NOT NULL AND sp.offer_price >= 0
            AND sp.offer_price < p.price
            AND (sp.starts_at IS NULL OR sp.starts_at <= CURRENT_DATE)
            AND (sp.ends_at IS NULL OR sp.ends_at >= CURRENT_DATE)
          ORDER BY sp.offer_price ASC, sp.sort_order ASC, sp.id DESC
          LIMIT 1
        ) promo ON TRUE
        WHERE p.id = $1 AND p.active = 1
        FOR UPDATE OF p
      `, [productId]);

      if (product.rowCount === 0) throw new Error('सामान उपलब्ध नहीं है');

      const p = product.rows[0];
      if (Number(p.stock) < quantity) {
  throw new Error(
    `${p.name} का पर्याप्त स्टॉक उपलब्ध नहीं है। उपलब्ध मात्रा: ${p.stock}`
  );
      }
      total += Number(p.price) * quantity;
      verifiedItems.push({ ...p, quantity });
    }

    const deliveryFee = total > 500 ? 0 : 10;

    
    // हर नए ऑर्डर के लिए अलग, अनुमान न लगाया जा सकने वाला निजी ट्रैकिंग कोड।
    const trackingToken = crypto.randomBytes(24).toString('hex');
    const order = await client.query(
      `INSERT INTO orders
       (customer_name, phone, address, village, total, delivery_fee, payment_method, tracking_token, referred_by_code)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NULLIF($9, '')) RETURNING id`,
      [
        customer_name,
        phone,
        address,
        village || '',
        total,
        deliveryFee,
        payment_method,
        trackingToken,
        referredByCode
      ]
    );

    for (const item of verifiedItems) {
      await client.query(
        `INSERT INTO order_items
         (order_id, product_id, product_name, price, quantity, cost_price)
         VALUES ($1, $2, $3, $4, $5, $6)`,
        [
          order.rows[0].id,
          item.id,
          item.name,
          item.price,
          item.quantity,
          item.cost_price || 0
        ]
      );

      await client.query(
        `UPDATE products
         SET stock = stock - $1
         WHERE id = $2`,
        [item.quantity, item.id]
      );
    }

    await client.query('COMMIT');

    const orderId = order.rows[0].id;

sendPushToAdmins(orderId).catch(error => {
  console.error('Push notification failed:', error);
});
    res.status(201).json({
  message: 'ऑर्डर सफलतापूर्वक दर्ज हुआ',
  order_id: order.rows[0].id,
  tracking_token: trackingToken,
  total: total,
  delivery_fee: deliveryFee
});

} catch (error) {
  await client.query('ROLLBACK');
  console.error(error);
  res.status(400).json({
    error: error.message || 'ऑर्डर नहीं हो सका'
  });

} finally {
  client.release();
}
});

// सुरक्षा: केवल मोबाइल नंबर से किसी ग्राहक की पूरी ऑर्डर हिस्ट्री सार्वजनिक नहीं की जाती।
app.get('/api/orders/history', (req, res) => {
  res.status(410).json({
    error: 'सुरक्षा के लिए मोबाइल नंबर से पूरी ऑर्डर हिस्ट्री उपलब्ध नहीं है। इस डिवाइस पर सेव ऑर्डर देखें या ऑर्डर ट्रैकिंग कोड इस्तेमाल करें।'
  });
});

const orderTrackingLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 30,
  standardHeaders: true,
  legacyHeaders: false
});

app.get('/api/orders/:id/status', orderTrackingLimiter, async (req, res) => {
  try {
    const orderId = Number(req.params.id);
    const token = String(req.query.token || '').trim().toLowerCase();

    if (!Number.isInteger(orderId) || orderId < 1 || !/^[a-f0-9]{48}$/.test(token)) {
      return res.status(400).json({ error: 'ऑर्डर नंबर और सही निजी ट्रैकिंग कोड भरें।' });
    }

    const result = await pool.query(
      `SELECT id, customer_name, status, total, delivery_fee, payment_method, created_at, updated_at
       FROM orders
       WHERE id = $1 AND tracking_token = $2`,
      [orderId, token]
    );
    if (!result.rowCount) {
      return res.status(404).json({ error: 'ऑर्डर नहीं मिला। ऑर्डर नंबर और ट्रैकिंग कोड जाँचें।' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error('Order tracking error:', error.message);
    res.status(500).json({ error: 'ऑर्डर की स्थिति नहीं मिल सकी' });
  }
});
    console.log('LOGIN ROUTE SETUP');
app.post('/api/admin/login', loginLimiter, async (req, res) => {
  console.log('ADMIN LOGIN ROUTE REGISTERED');
  try {
    const { username, password } = req.body;
    const result = await pool.query(
      'SELECT id, password_hash FROM admins WHERE username = $1',
      [username]
    );

    if (!result.rowCount || !(await bcrypt.compare(password || '', result.rows[0].password_hash))) {
      return res.status(401).json({ error: 'यूजरनेम या पासवर्ड गलत है' });
    }

    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: 'लॉगिन नहीं हो सका' });
      req.session.adminId = result.rows[0].id;
      res.json({ message: 'लॉगिन सफल' });
    });
  } catch (error) {
    res.status(500).json({ error: 'लॉगिन में समस्या हुई' });
  }
});

app.post('/api/admin/logout', requireAdmin, (req, res) => {
  req.session.destroy(() => {
    res.json({ message: 'लॉगआउट सफल' });
  });
});

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ loggedIn: true });
});


app.get('/api/admin/orders', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        o.*,
        COALESCE(
          (
            SELECT json_agg(
              json_build_object(
                'product_name', oi.product_name,
                'price', oi.price,
                'quantity', oi.quantity
              )
            )
            FROM order_items oi
            WHERE oi.order_id = o.id
          ),
          '[]'::json
        ) AS items
      FROM orders o
      ORDER BY o.id DESC
    `);

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'ऑर्डर लोड नहीं हुए' });
  }
});


app.get('/api/admin/stats', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        COUNT(*) FILTER (
          WHERE created_at::date = CURRENT_DATE AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
        ) AS today_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (
            WHERE created_at::date = CURRENT_DATE AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0) AND BTRIM(status) != 'रद्द'
          ), 0
        ) AS today_sales,

        COUNT(*) FILTER (
          WHERE created_at >= date_trunc('week', CURRENT_DATE) AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
        ) AS weekly_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (
            WHERE created_at >= date_trunc('week', CURRENT_DATE) AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0) AND BTRIM(status) != 'रद्द'
          ), 0
        ) AS weekly_sales,

        COUNT(*) FILTER (
          WHERE created_at >= date_trunc('month', CURRENT_DATE) AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
        ) AS monthly_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (
            WHERE created_at >= date_trunc('month', CURRENT_DATE) AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0) AND BTRIM(status) != 'रद्द'
          ), 0
        ) AS monthly_sales,
COUNT(*) FILTER (WHERE BTRIM(status) = 'नया' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS new_status_orders,
COUNT(*) FILTER (WHERE BTRIM(status) = 'स्वीकार' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS accepted_orders,
COUNT(*) FILTER (WHERE BTRIM(status) = 'तैयार' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS ready_orders,
COUNT(*) FILTER (WHERE BTRIM(status) = 'रास्ते में' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS on_the_way_orders,
COUNT(*) FILTER (WHERE BTRIM(status) = 'डिलीवर' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS delivered_orders,
COUNT(*) FILTER (WHERE BTRIM(status) = 'रद्द' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS cancelled_orders,
        COUNT(*) FILTER (WHERE id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)) AS total_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (WHERE BTRIM(status) != 'रद्द' AND id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)), 0
        ) AS total_sales

      FROM orders
    `);

   const dailyResult = await pool.query(`
  SELECT
    TO_CHAR(d.day, 'DD Mon') AS label,
    COALESCE(SUM(o.total + o.delivery_fee), 0) AS sales
  FROM generate_series(
    CURRENT_DATE - INTERVAL '6 days',
    CURRENT_DATE,
    INTERVAL '1 day'
  ) AS d(day)
  LEFT JOIN orders o
    ON o.created_at::date = d.day::date AND BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
  GROUP BY d.day
  ORDER BY d.day
`);

res.json({
  ...result.rows[0],
  daily_sales: dailyResult.rows
});

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'रिपोर्ट लोड नहीं हुई' });
  }
});
app.get('/api/admin/monthly-profit', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        TO_CHAR(DATE_TRUNC('month', o.created_at), 'YYYY-MM') AS month,
        COALESCE(SUM(oi.price * oi.quantity), 0) AS sales,
        COALESCE(SUM(
          (CASE WHEN oi.cost_price > 0
          THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END)
          * oi.quantity
        ), 0) AS cost,
        COALESCE(SUM(
          (oi.price - CASE WHEN oi.cost_price > 0
          THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END)
          * oi.quantity
        ), 0) AS profit
      FROM order_items oi
      JOIN orders o ON o.id = oi.order_id
      LEFT JOIN products p ON p.id = oi.product_id
      WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
      GROUP BY DATE_TRUNC('month', o.created_at)
      ORDER BY DATE_TRUNC('month', o.created_at)
    `);

    res.json(result.rows);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'महीने की रिपोर्ट लोड नहीं हुई' });
  }
});
app.get('/api/admin/profit-range', requireAdmin, async (req, res) => {
  try {
    const { from, to } = req.query;

    if (
      !from || !to ||
      !/^\d{4}-\d{2}-\d{2}$/.test(from) ||
      !/^\d{4}-\d{2}-\d{2}$/.test(to) ||
      from > to
    ) {
      return res.status(400).json({ error: 'सही तारीख चुनें' });
    }

    const result = await pool.query(`
      SELECT
        COALESCE(SUM(oi.price * oi.quantity), 0) AS sales,
        COALESCE(SUM(
          (CASE WHEN oi.cost_price > 0
          THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END)
          * oi.quantity
        ), 0) AS cost,
        COALESCE(SUM(
          (oi.price - CASE WHEN oi.cost_price > 0
          THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END)
          * oi.quantity
        ), 0) AS profit
      FROM order_items oi
      JOIN orders o ON o.id = oi.order_id
      LEFT JOIN products p ON p.id = oi.product_id
      WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
        AND o.created_at >= $1::date
        AND o.created_at < ($2::date + INTERVAL '1 day')
    `, [from, to]);

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'अवधि की रिपोर्ट लोड नहीं हुई' });
  }
});
app.get('/api/admin/profit-by-date', requireAdmin, async (req, res) => {
  try {
    const { date } = req.query;

    if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
      return res.status(400).json({ error: 'सही तारीख चुनें' });
    }

    const result = await pool.query(`
      SELECT
        COALESCE(SUM(oi.price * oi.quantity), 0) AS sales,
        COALESCE(SUM(
          (CASE WHEN oi.cost_price > 0
          THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END)
          * oi.quantity
        ), 0) AS cost,
        COALESCE(SUM(
          (oi.price - CASE WHEN oi.cost_price > 0
          THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END)
          * oi.quantity
        ), 0) AS profit
      FROM order_items oi
      JOIN orders o ON o.id = oi.order_id
      LEFT JOIN products p ON p.id = oi.product_id
      WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
        AND o.created_at >= $1::date
        AND o.created_at < ($1::date + INTERVAL '1 day')
    `, [date]);

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'तारीख की रिपोर्ट लोड नहीं हुई' });
  }
});
app.get('/api/admin/profit', requireAdmin, async (req, res) => {
  try {
    const summary = await pool.query(`
      SELECT
        COALESCE(SUM(oi.price * oi.quantity), 0) AS total_sales,
        COALESCE(SUM(
  (CASE WHEN oi.cost_price > 0 THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
), 0) AS total_cost,
        COALESCE(SUM(
  (oi.price - CASE WHEN oi.cost_price > 0 THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
), 0) AS gross_profit
      FROM order_items oi
JOIN orders o ON o.id = oi.order_id
LEFT JOIN products p ON p.id = oi.product_id
      WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
    `);
const dailyProfit = await pool.query(`
  SELECT
    COALESCE(SUM(oi.price * oi.quantity), 0) AS sales,
    COALESCE(SUM(
      (CASE WHEN oi.cost_price > 0 THEN oi.cost_price
      ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
    ), 0) AS cost,
    COALESCE(SUM(
      (oi.price - CASE WHEN oi.cost_price > 0 THEN oi.cost_price
      ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
    ), 0) AS profit
  FROM order_items oi
  JOIN orders o ON o.id = oi.order_id
  LEFT JOIN products p ON p.id = oi.product_id
  WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
    AND o.created_at >= CURRENT_DATE
`);

const weeklyProfit = await pool.query(`
  SELECT
    COALESCE(SUM(oi.price * oi.quantity), 0) AS sales,
    COALESCE(SUM(
      (CASE WHEN oi.cost_price > 0 THEN oi.cost_price
      ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
    ), 0) AS cost,
    COALESCE(SUM(
      (oi.price - CASE WHEN oi.cost_price > 0 THEN oi.cost_price
      ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
    ), 0) AS profit
  FROM order_items oi
  JOIN orders o ON o.id = oi.order_id
  LEFT JOIN products p ON p.id = oi.product_id
  WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
    AND o.created_at >= DATE_TRUNC('week', CURRENT_DATE)
`);

const monthlyProfit = await pool.query(`
  SELECT
    COALESCE(SUM(oi.price * oi.quantity), 0) AS sales,
    COALESCE(SUM(
      (CASE WHEN oi.cost_price > 0 THEN oi.cost_price
      ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
    ), 0) AS cost,
    COALESCE(SUM(
      (oi.price - CASE WHEN oi.cost_price > 0 THEN oi.cost_price
      ELSE COALESCE(p.cost_price, 0) END) * oi.quantity
    ), 0) AS profit
  FROM order_items oi
  JOIN orders o ON o.id = oi.order_id
  LEFT JOIN products p ON p.id = oi.product_id
  WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
    AND o.created_at >= DATE_TRUNC('month', CURRENT_DATE)
`);
    const products = await pool.query(`
      SELECT
        MIN(TRIM(oi.product_name)) AS product_name,
        SUM(oi.quantity) AS total_quantity,
        SUM(oi.price * oi.quantity) AS total_sales,
        SUM((CASE WHEN oi.cost_price > 0 THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END) * oi.quantity) AS total_cost,
        SUM((oi.price - CASE WHEN oi.cost_price > 0 THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END) * oi.quantity) AS gross_profit
      FROM order_items oi
      JOIN orders o ON o.id = oi.order_id
      LEFT JOIN products p ON p.id = oi.product_id
      WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
      GROUP BY LOWER(TRIM(oi.product_name))
      ORDER BY gross_profit DESC
    `);
res.json({
  ...summary.rows[0],
  today: dailyProfit.rows[0],
  week: weeklyProfit.rows[0],
  month: monthlyProfit.rows[0],
  products: products.rows
});
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'मुनाफा रिपोर्ट लोड नहीं हुई' });
  }
});

app.get('/api/admin/top-products', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        MIN(TRIM(oi.product_name)) AS product_name,
        SUM(oi.quantity) AS total_quantity,
        SUM(oi.price * oi.quantity) AS total_sales
      FROM order_items oi
      JOIN orders o ON o.id = oi.order_id
      WHERE BTRIM(o.status) != 'रद्द' AND o.id > COALESCE((SELECT setting_value::bigint FROM app_settings WHERE setting_key='test_orders_through_id'), 0)
      GROUP BY LOWER(TRIM(oi.product_name))
      ORDER BY total_quantity DESC
      LIMIT 10
    `);

    res.json(result.rows);

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'टॉप सामान की रिपोर्ट लोड नहीं हुई' });
  }
});


// Referral report: only genuine orders created after the test-order cutoff.
app.get('/api/admin/referrals', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        UPPER(TRIM(o.referred_by_code)) AS referral_code,
        COUNT(*)::int AS total_orders,
        COUNT(*) FILTER (WHERE BTRIM(o.status) = 'डिलीवर')::int AS delivered_orders,
        COUNT(*) FILTER (WHERE BTRIM(o.status) = 'रद्द')::int AS cancelled_orders,
        COALESCE(SUM(o.total + o.delivery_fee) FILTER (WHERE BTRIM(o.status) <> 'रद्द'), 0)::numeric(12,2) AS total_sales,
        MAX(o.created_at) AS last_order_at,
        COALESCE(
          json_agg(
            json_build_object(
              'order_id', o.id,
              'customer_name', o.customer_name,
              'phone', o.phone,
              'village', o.village,
              'status', o.status,
              'total', o.total,
              'delivery_fee', o.delivery_fee,
              'created_at', o.created_at
            ) ORDER BY o.created_at DESC
          ), '[]'::json
        ) AS orders
      FROM orders o
      WHERE o.id > COALESCE((
        SELECT setting_value::bigint FROM app_settings
        WHERE setting_key = 'test_orders_through_id'
      ), 0)
        AND NULLIF(TRIM(o.referred_by_code), '') IS NOT NULL
      GROUP BY UPPER(TRIM(o.referred_by_code))
      ORDER BY last_order_at DESC
    `);
    const summary = result.rows.reduce((a, r) => {
      a.referral_codes += 1;
      a.total_orders += Number(r.total_orders || 0);
      a.delivered_orders += Number(r.delivered_orders || 0);
      a.cancelled_orders += Number(r.cancelled_orders || 0);
      a.total_sales += Number(r.total_sales || 0);
      return a;
    }, { referral_codes: 0, total_orders: 0, delivered_orders: 0, cancelled_orders: 0, total_sales: 0 });
    res.json({ summary, referrals: result.rows, data: result.rows });
  } catch (error) {
    console.error('Referral report error:', error);
    res.status(500).json({ error: 'रेफरल रिपोर्ट लोड नहीं हुई' });
  }
});

app.get('/api/admin/customers', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT o.phone,
             MAX(o.customer_name) AS customer_name,
             MAX(NULLIF(o.village, '')) AS village,
             COUNT(*)::int AS order_count,
             COALESCE(SUM(o.total + o.delivery_fee), 0) AS total_spent,
             MAX(o.created_at) AS last_order_at
      FROM orders o
      WHERE o.id > COALESCE((
        SELECT setting_value::bigint FROM app_settings
        WHERE setting_key = 'test_orders_through_id'
      ), 0)
        AND BTRIM(o.status) != 'रद्द'
      GROUP BY o.phone
      ORDER BY order_count DESC, last_order_at DESC
    `);
    res.json(result.rows);
  } catch (error) {
    console.error('Customer list error:', error);
    res.status(500).json({ error: 'ग्राहक सूची लोड नहीं हुई' });
  }
});

app.get('/api/admin/products', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        id,
        name,
        name_en,
        price,
        image,
        cost_price,
        (price - cost_price) AS profit_per_item,
        category,
        stock,
        active
      FROM products
      ORDER BY id DESC
    `);

    res.json(result.rows);

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'सामान की सूची लोड नहीं हुई' });
  }
});

app.patch('/api/admin/orders/:id', requireAdmin, async (req, res) => {
  const allowed = ['नया', 'स्वीकार', 'तैयार', 'रास्ते में', 'डिलीवर', 'रद्द'];
  const { status } = req.body;

  if (!allowed.includes(status)) {
    return res.status(400).json({ error: 'गलत स्थिति' });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const order = await client.query(
      'SELECT id, status FROM orders WHERE id = $1 FOR UPDATE',
      [req.params.id]
    );

    if (!order.rowCount) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'ऑर्डर नहीं मिला' });
    }

    const oldStatus = order.rows[0].status;

    if (oldStatus === 'रद्द' && status !== 'रद्द') {
      await client.query('ROLLBACK');
      return res.status(400).json({ error: 'रद्द ऑर्डर दोबारा शुरू नहीं किया जा सकता' });
    }

    if (oldStatus !== 'रद्द' && status === 'रद्द') {
      const items = await client.query(
        `SELECT product_id, SUM(quantity) AS quantity
         FROM order_items
         WHERE order_id = $1 AND product_id IS NOT NULL
         GROUP BY product_id`,
        [req.params.id]
      );

      for (const item of items.rows) {
        await client.query(
          'UPDATE products SET stock = stock + $1 WHERE id = $2',
          [Number(item.quantity), item.product_id]
        );
      }
    }

    await client.query(
   'UPDATE orders SET status = $1, updated_at = NOW() WHERE id = $2',
      [status, req.params.id]
    );

    await client.query('COMMIT');

    res.json({ message: 'स्थिति अपडेट हो गई' });

  } catch (error) {
    await client.query('ROLLBACK');
    console.error(error);
    res.status(500).json({ error: 'अपडेट नहीं हुआ' });

  } finally {
    client.release();
  }
});
app.post('/api/admin/products', requireAdmin, async (req, res) => {
  const { name, name_en, price, cost_price, category, image, stock } = req.body;

  if (!name || !Number.isFinite(Number(price)) || Number(price) < 0) {
    return res.status(400).json({ error: 'सामान का नाम और सही कीमत भरें' });
  }

  try {
    const cleanName = String(name)
  .normalize('NFC')
  .trim()
  .replace(/\s+/g, ' ');
const finalName = cleanName.replace(/धुप/g, 'धूप');
const duplicate = await pool.query(
  `SELECT id FROM products
  WHERE LOWER(REPLACE(TRIM(name), 'ु', 'ू')) =
      LOWER(REPLACE(TRIM($1), 'ु', 'ू'))
   LIMIT 1`,
  [finalName]
);

if (duplicate.rowCount > 0) {
  return res.status(409).json({
    error: 'इस नाम का सामान पहले से मौजूद है। दूसरा नाम लिखें।'
  });
}
    const result = await pool.query(
      `INSERT INTO products
       (name, name_en, price, cost_price, category, image, stock)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING *`,
      [
        finalName,
        name_en || '',
        price,
        Math.max(0, Number(req.body.cost_price) || 0),
        category || '',
        image || '',
        Math.max(0, parseInt(stock, 10) || 0)
      ]
    );
res.status(201).json(result.rows[0]);
      } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'सामान सेव नहीं हुआ' });
  }
});
app.patch('/api/admin/products/:id/stock', requireAdmin, async (req, res) => {
  const stock = Number(req.body.stock);
  const id = Number(req.params.id);

  if (!Number.isInteger(stock) || stock < 0) {
    return res.status(400).json({ error: 'सही स्टॉक मात्रा भरें' });
  }

  try {
    const result = await pool.query(
      'UPDATE products SET stock = $1 WHERE id = $2 RETURNING *',
      [stock, id]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({ error: 'सामान नहीं मिला' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    res.status(500).json({ error: 'स्टॉक अपडेट नहीं हुआ' });
  }
});

app.patch('/api/admin/products/:id', requireAdmin, async (req, res) => {
  const { name, name_en, price, cost_price, category, image, active } = req.body;

  try {
    const cleanName = name == null
      ? null
      : String(name).normalize('NFC').trim().replace(/\s+/g, ' ');

    const finalName = cleanName == null
      ? null
      : cleanName.replace(/धुप/g, 'धूप');

    if (finalName) {
      const duplicate = await pool.query(
        `SELECT id FROM products
         WHERE LOWER(REPLACE(TRIM(name), 'धुप', 'धूप')) =
               LOWER(REPLACE(TRIM($1), 'धुप', 'धूप'))
           AND id != $2
         LIMIT 1`,
        [finalName, req.params.id]
      );

      if (duplicate.rowCount > 0) {
        return res.status(409).json({
          error: 'इस नाम का दूसरा सामान पहले से मौजूद है।'
        });
      }
    }

    const result = await pool.query(
      `UPDATE products
       SET name = COALESCE($1, name),
           name_en = COALESCE($2, name_en),
           price = COALESCE($3, price),
           cost_price = COALESCE($4, cost_price),
           category = COALESCE($5, category),
           image = COALESCE($6, image),
           active = COALESCE($7, active)
       WHERE id = $8 RETURNING *`,
      [
        finalName,
        name_en ?? null,
        price ?? null,
        cost_price ?? null,
        category ?? null,
        image ?? null,
        active ?? null,
        req.params.id
      ]
    );

    if (!result.rowCount) {
      return res.status(404).json({ error: 'सामान नहीं मिला' });
    }

    res.json(result.rows[0]);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'सामान अपडेट नहीं हुआ' });
  }
});

app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
  try {
    await pool.query('UPDATE products SET active = 0 WHERE id = $1', [req.params.id]);
    res.json({ message: 'सामान हटाया गया' });
  } catch (error) {
    res.status(500).json({ error: 'सामान हटाया नहीं जा सका' });
  }
});

app.get('/api/admin/push-public-key', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT public_key FROM push_vapid_keys WHERE id = 1'
    );

    if (!result.rows.length) {
      return res.status(500).json({ error: 'Push key नहीं मिली' });
    }

    res.json({ publicKey: result.rows[0].public_key });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Push key नहीं मिली' });
  }
});

app.post('/api/admin/push-subscribe', requireAdmin, async (req, res) => {
  const subscription = req.body;

  if (!subscription || !subscription.endpoint || !subscription.keys) {
    return res.status(400).json({ error: 'गलत subscription' });
  }

  try {
    await pool.query(
      'INSERT INTO push_subscriptions (subscription) VALUES ($1)',
      [JSON.stringify(subscription)]
    );

    res.json({ message: 'Push notification चालू हो गया' });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'Subscription सेव नहीं हुआ' });
  }
});

app.get('/api/test', (req, res) => {
  res.json({ message: 'API सही चल रही है' });
});
app.use(express.static(path.join(__dirname, 'public')));

app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

async function start() {
  try {
    await initDatabase();

    app.listen(PORT, '0.0.0.0', () => {
      console.log(`Jay Enterprises running on port ${PORT}`);
    });

  } catch (error) {
    console.error('Database initialization failed:', error);
    process.exit(1);
  }
}
start();
