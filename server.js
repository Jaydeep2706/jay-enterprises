const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const crypto = require('crypto');
const Razorpay = require('razorpay');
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
const razorpay = process.env.RAZORPAY_KEY_ID && process.env.RAZORPAY_KEY_SECRET
  ? new Razorpay({ key_id: process.env.RAZORPAY_KEY_ID, key_secret: process.env.RAZORPAY_KEY_SECRET })
  : null;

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
      created_at TIMESTAMPTZ DEFAULT NOW()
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
  `);
  await pool.query(`
    ALTER TABLE orders
    ADD COLUMN IF NOT EXISTS payment_method TEXT DEFAULT 'Cash on Delivery';
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_status TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS razorpay_order_id TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS razorpay_payment_id TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS razorpay_signature TEXT;
    ALTER TABLE orders ADD COLUMN IF NOT EXISTS payment_items JSONB;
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
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()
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

app.get('/api/products', async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, name_en, price, category, image, active, stock FROM products ORDER BY id DESC'
    );
    res.json(result.rows);
  } catch (error) {
    res.status(500).json({ error: 'सामान लोड नहीं हो सका' });
  }
});

// Razorpay: create a local pending order and a Razorpay order. Stock is deducted only after verification.
app.post('/api/payments/create-order', async (req, res) => {
  if (!razorpay) return res.status(503).json({ error: 'ऑनलाइन भुगतान अभी कॉन्फ़िगर नहीं है' });
  const { customer_name, phone, address, village, items } = req.body;
  if (!customer_name || !/^\d{10}$/.test(String(phone || '').replace(/\D/g, '')) || !address || !Array.isArray(items) || !items.length) {
    return res.status(400).json({ error: 'कृपया नाम, सही मोबाइल नंबर, पता और सामान भरें' });
  }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    let total = 0;
    const verifiedItems = [];
    for (const item of items) {
      const productId = Number(item.product_id), quantity = Number(item.quantity);
      if (!Number.isInteger(productId) || !Number.isInteger(quantity) || quantity < 1 || quantity > 100) throw new Error('गलत सामान या मात्रा');
      const result = await client.query('SELECT id, name, price, stock, cost_price FROM products WHERE id=$1 AND active=1 FOR UPDATE', [productId]);
      if (!result.rowCount) throw new Error('सामान उपलब्ध नहीं है');
      const product = result.rows[0];
      if (Number(product.stock) < quantity) throw new Error(`${product.name} का पर्याप्त स्टॉक उपलब्ध नहीं है`);
      total += Number(product.price) * quantity;
      verifiedItems.push({ id: product.id, name: product.name, price: Number(product.price), quantity, cost_price: Number(product.cost_price || 0) });
    }
    const deliveryFee = total > 500 ? 0 : 10;
    const amountPaise = Math.round((total + deliveryFee) * 100);
    const rpOrder = await razorpay.orders.create({ amount: amountPaise, currency: 'INR', receipt: `jay-${Date.now()}`.slice(0, 40), notes: { store: 'Jay Enterprises' } });
    const localOrder = await client.query(
      `INSERT INTO orders (customer_name, phone, address, village, total, delivery_fee, status, payment_method, payment_status, razorpay_order_id, payment_items)
       VALUES ($1,$2,$3,$4,$5,$6,'भुगतान लंबित','Razorpay','pending',$7,$8::jsonb) RETURNING id`,
      [String(customer_name).trim(), String(phone).replace(/\D/g, ''), String(address).trim(), village || '', total, deliveryFee, rpOrder.id, JSON.stringify(verifiedItems)]
    );
    await client.query('COMMIT');
    res.status(201).json({ key_id: process.env.RAZORPAY_KEY_ID, razorpay_order_id: rpOrder.id, amount: amountPaise, currency: 'INR', order_id: localOrder.rows[0].id, total, delivery_fee: deliveryFee });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Razorpay create order error:', error);
    res.status(400).json({ error: error.message || 'भुगतान ऑर्डर नहीं बन सका' });
  } finally { client.release(); }
});

app.post('/api/payments/verify', async (req, res) => {
  if (!razorpay) return res.status(503).json({ error: 'ऑनलाइन भुगतान अभी कॉन्फ़िगर नहीं है' });
  const { razorpay_order_id, razorpay_payment_id, razorpay_signature } = req.body;
  if (!razorpay_order_id || !razorpay_payment_id || !razorpay_signature) return res.status(400).json({ error: 'भुगतान की जानकारी अधूरी है' });
  const expected = crypto.createHmac('sha256', process.env.RAZORPAY_KEY_SECRET).update(`${razorpay_order_id}|${razorpay_payment_id}`).digest('hex');
  const a = Buffer.from(expected), b = Buffer.from(String(razorpay_signature));
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return res.status(400).json({ error: 'भुगतान सत्यापन विफल हुआ' });
  let payment;
  try {
    payment = await razorpay.payments.fetch(razorpay_payment_id);
    const expectedAmountForCapture = Math.round((Number((await pool.query('SELECT total + delivery_fee AS amount FROM orders WHERE razorpay_order_id=$1', [razorpay_order_id])).rows[0]?.amount || 0)) * 100);
    if (payment.status === 'authorized' && expectedAmountForCapture > 0) {
      await razorpay.payments.capture(razorpay_payment_id, expectedAmountForCapture, 'INR');
      payment = await razorpay.payments.fetch(razorpay_payment_id);
    }
  } catch (error) { console.error('Razorpay fetch/capture payment error:', error); return res.status(400).json({ error: 'भुगतान की पुष्टि या कैप्चर नहीं हो सका' }); }
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const found = await client.query('SELECT * FROM orders WHERE razorpay_order_id=$1 FOR UPDATE', [razorpay_order_id]);
    if (!found.rowCount) throw new Error('ऑर्डर नहीं मिला');
    const order = found.rows[0];
    if (order.payment_status === 'paid') { await client.query('COMMIT'); return res.json({ success: true, order_id: order.id, already_paid: true }); }
    const expectedAmount = Math.round((Number(order.total) + Number(order.delivery_fee)) * 100);
    if (payment.order_id !== razorpay_order_id || Number(payment.amount) !== expectedAmount || payment.currency !== 'INR' || payment.status !== 'captured') throw new Error('भुगतान सफलतापूर्वक कैप्चर नहीं हुआ');
    const items = Array.isArray(order.payment_items) ? order.payment_items : [];
    for (const item of items) {
      const product = await client.query('SELECT id, name, stock FROM products WHERE id=$1 AND active=1 FOR UPDATE', [item.id]);
      if (!product.rowCount || Number(product.rows[0].stock) < Number(item.quantity)) {
        await client.query("UPDATE orders SET payment_status='stock_issue', status='भुगतान समस्या', razorpay_payment_id=$1, razorpay_signature=$2, updated_at=NOW() WHERE id=$3", [razorpay_payment_id, razorpay_signature, order.id]);
        await client.query('COMMIT');
        return res.status(409).json({ error: 'भुगतान प्राप्त हुआ, लेकिन सामान का स्टॉक उपलब्ध नहीं है। कृपया दुकान से संपर्क करें; रिफंड की जाँच करनी होगी।', order_id: order.id, payment_received: true });
      }
      await client.query(`INSERT INTO order_items (order_id, product_id, product_name, price, quantity, cost_price) VALUES ($1,$2,$3,$4,$5,$6)`, [order.id, item.id, item.name, item.price, item.quantity, item.cost_price || 0]);
      await client.query('UPDATE products SET stock=stock-$1 WHERE id=$2', [item.quantity, item.id]);
    }
    await client.query("UPDATE orders SET payment_status='paid', status='नया', razorpay_payment_id=$1, razorpay_signature=$2, updated_at=NOW() WHERE id=$3", [razorpay_payment_id, razorpay_signature, order.id]);
    await client.query('COMMIT');
    sendPushToAdmins(order.id).catch(error => console.error('Push notification failed:', error));
    res.json({ success: true, order_id: order.id, message: 'भुगतान सत्यापित और ऑर्डर पक्का हो गया' });
  } catch (error) {
    await client.query('ROLLBACK');
    console.error('Razorpay verification error:', error);
    res.status(400).json({ error: error.message || 'भुगतान सत्यापित नहीं हो सका' });
  } finally { client.release(); }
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

      const product = await client.query(
  'SELECT id, name, price, stock, cost_price FROM products WHERE id = $1 AND active = 1 FOR UPDATE',
  [productId]
);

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

    
    const order = await client.query(
      `INSERT INTO orders
       (customer_name, phone, address, village, total, delivery_fee, payment_method)
       VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id`,
      [
        customer_name,
        phone,
        address,
        village || '',
        total,
        deliveryFee,
        payment_method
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
app.get('/api/orders/:id/status', async (req, res) => {
  try {
    const orderId = Number(req.params.id);
    const phone = String(req.query.phone || '').replace(/\D/g, '');

    if (!Number.isInteger(orderId) || orderId < 1 || phone.length !== 10) {
      return res.status(400).json({ error: 'सही ऑर्डर नंबर और मोबाइल नंबर भरें' });
    }

    const result = await pool.query(
  `SELECT id, customer_name, status, total, delivery_fee, payment_method, created_at, updated_at
   FROM orders
   WHERE id = $1 AND phone = $2`,
  [orderId, phone]
);
    if (!result.rowCount) {
      return res.status(404).json({ error: 'ऑर्डर नहीं मिला। जानकारी जाँचें।' });
    }

    res.json(result.rows[0]);

  } catch (error) {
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
          WHERE created_at::date = CURRENT_DATE AND COALESCE(payment_status, '') NOT IN ('pending','stock_issue')
        ) AS today_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (
            WHERE created_at::date = CURRENT_DATE AND COALESCE(payment_status, '') NOT IN ('pending','stock_issue')
          ), 0
        ) AS today_sales,

        COUNT(*) FILTER (
          WHERE created_at >= date_trunc('week', CURRENT_DATE) AND COALESCE(payment_status, '') NOT IN ('pending','stock_issue')
        ) AS weekly_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (
            WHERE created_at >= date_trunc('week', CURRENT_DATE) AND COALESCE(payment_status, '') NOT IN ('pending','stock_issue')
          ), 0
        ) AS weekly_sales,

        COUNT(*) FILTER (
          WHERE created_at >= date_trunc('month', CURRENT_DATE) AND COALESCE(payment_status, '') NOT IN ('pending','stock_issue')
        ) AS monthly_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (
            WHERE created_at >= date_trunc('month', CURRENT_DATE) AND COALESCE(payment_status, '') NOT IN ('pending','stock_issue')
          ), 0
        ) AS monthly_sales,
COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue') AND status = 'नया') AS new_status_orders,
COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue') AND status = 'स्वीकार') AS accepted_orders,
COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue') AND status = 'तैयार') AS ready_orders,
COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue') AND status = 'रास्ते में') AS on_the_way_orders,
COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue') AND status = 'डिलीवर') AS delivered_orders,
COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue') AND status = 'रद्द') AS cancelled_orders,
        COUNT(*) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue')) AS total_orders,

        COALESCE(
          SUM(total + delivery_fee) FILTER (WHERE COALESCE(payment_status, '') NOT IN ('pending','stock_issue')), 0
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
    ON o.created_at::date = d.day::date AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
      WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
      WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
      WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
      WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
  WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
  WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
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
  WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
    AND o.created_at >= DATE_TRUNC('month', CURRENT_DATE)
`);
    const products = await pool.query(`
      SELECT
        oi.product_name,
        SUM(oi.quantity) AS total_quantity,
        SUM(oi.price * oi.quantity) AS total_sales,
        SUM((CASE WHEN oi.cost_price > 0 THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END) * oi.quantity) AS total_cost,
        SUM((oi.price - CASE WHEN oi.cost_price > 0 THEN oi.cost_price ELSE COALESCE(p.cost_price, 0) END) * oi.quantity) AS gross_profit
      FROM order_items oi
      JOIN orders o ON o.id = oi.order_id
      LEFT JOIN products p ON p.id = oi.product_id
      WHERE o.status != 'रद्द' AND COALESCE(o.payment_status, '') NOT IN ('pending','stock_issue')
      GROUP BY oi.product_name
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
        product_name,
        SUM(quantity) AS total_quantity,
        SUM(price * quantity) AS total_sales
      FROM order_items
      GROUP BY product_name
      ORDER BY total_quantity DESC
      LIMIT 10
    `);

    res.json(result.rows);

  } catch (error) {
    console.error(error);
    res.status(500).json({ error: 'टॉप सामान की रिपोर्ट लोड नहीं हुई' });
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
