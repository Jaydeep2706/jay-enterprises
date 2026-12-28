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
  payment_method = 'Cash on Delivery'
} = req.body;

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

      const p = product
