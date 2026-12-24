const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const { Pool } = require("pg");

const app = express();
app.use(helmet());
app.use(cors({ origin: process.env.ALLOWED_ORIGIN ? process.env.ALLOWED_ORIGIN.split(",") : true }));
app.use(express.json({ limit: "2mb" }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !process.env.DATABASE_URL.includes("localhost") ? { rejectUnauthorized: false } : false
});

async function init() {
  await pool.query(\`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, full_name TEXT NOT NULL, phone TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, user_type TEXT NOT NULL CHECK (user_type IN ('farmer','broker','company')),
      owner_name TEXT, owner_phone TEXT, status TEXT NOT NULL DEFAULT 'pending',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS stock_offers (
      id BIGSERIAL PRIMARY KEY, seller_id BIGINT NOT NULL REFERENCES users(id),
      commodity TEXT NOT NULL, variety TEXT, quality TEXT, quantity_mt NUMERIC(12,3) NOT NULL,
      hsn_code TEXT, asking_price NUMERIC(12,2), stock_location TEXT NOT NULL,
      delivery_mode TEXT CHECK (delivery_mode IN ('company_godown','seller_location_inspection')),
      status TEXT NOT NULL DEFAULT 'submitted', notes TEXT,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS orders (
      id BIGSERIAL PRIMARY KEY, offer_id BIGINT REFERENCES stock_offers(id),
      seller_id BIGINT NOT NULL REFERENCES users(id), order_status TEXT NOT NULL DEFAULT 'pending',
      vehicle_number TEXT, driver_name TEXT, driver_phone TEXT, loading_quantity_mt NUMERIC(12,3),
      bag_count INTEGER, loading_at TIMESTAMPTZ, dispatch_at TIMESTAMPTZ,
      arrival_at TIMESTAMPTZ, received_quantity_mt NUMERIC(12,3), quality_result TEXT,
      grn_number TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS payments (
      id BIGSERIAL PRIMARY KEY, order_id BIGINT NOT NULL REFERENCES orders(id),
      seller_id BIGINT NOT NULL REFERENCES users(id), amount NUMERIC(14,2) NOT NULL,
      payment_status TEXT NOT NULL DEFAULT 'pending', reference_number TEXT,
      paid_at TIMESTAMPTZ, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS company_rates (
      id BIGSERIAL PRIMARY KEY, commodity TEXT NOT NULL, grade TEXT NOT NULL,
      rate NUMERIC(12,2) NOT NULL, unit TEXT NOT NULL DEFAULT 'MT',
      effective_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), active BOOLEAN NOT NULL DEFAULT TRUE
    );
  \`);
}

function auth(req,res,next) {
  const token = (req.headers.authorization || "").replace(/^Bearer\s+/i,"");
  if (!token) return res.status(401).json({ error:"Authentication required" });
  try { req.user = jwt.verify(token, process.env.JWT_SECRET); next(); }
  catch { return res.status(401).json({ error:"Invalid or expired session" }); }
}
const asyncRoute = fn => (req,res,next) => Promise.resolve(fn(req,res,next)).catch(next);

app.get("/health", asyncRoute(async (_req,res) => {
  await pool.query("SELECT 1");
  res.json({ status:"ok", service:"Avani Feeds API" });
}));

app.post("/api/auth/register", asyncRoute(async (req,res) => {
  const { fullName, phone, password, userType, ownerName, ownerPhone } = req.body || {};
  if (!fullName || !phone || !password || !["farmer","broker","company"].includes(userType))
    return res.status(400).json({ error:"Full name, phone, password and valid user type are required" });
  if (String(password).length < 8) return res.status(400).json({ error:"Password must be at least 8 characters" });
  if (userType === "broker" && (!ownerName || !ownerPhone))
    return res.status(400).json({ error:"Broker registration requires actual stock owner details" });
  const hash = await bcrypt.hash(password,12);
  const q = await pool.query(
    "INSERT INTO users(full_name,phone,password_hash,user_type,owner_name,owner_phone) VALUES($1,$2,$3,$4,$5,$6) RETURNING id,full_name,user_type,status",
    [fullName,phone,hash,userType,ownerName || null,ownerPhone || null]);
  res.status(201).json({ message:"Registration submitted for company verification", user:q.rows[0] });
}));

app.post("/api/auth/login", asyncRoute(async (req,res) => {
  const { phone,password } = req.body || {};
  const q = await pool.query("SELECT * FROM users WHERE phone=$1",[phone || ""]);
  if (!q.rowCount || !(await bcrypt.compare(password || "",q.rows[0].password_hash)))
    return res.status(401).json({ error:"Invalid phone number or password" });
  const u=q.rows[0];
  if (u.status !== "approved") return res.status(403).json({ error:"Account is pending company verification", status:u.status });
  if (!process.env.JWT_SECRET) throw new Error("JWT_SECRET is not configured");
  const token=jwt.sign({ id:u.id, role:u.user_type },process.env.JWT_SECRET,{ expiresIn:"12h" });
  res.json({ token, user:{ id:u.id, fullName:u.full_name, userType:u.user_type } });
}));

app.get("/api/rates", auth, asyncRoute(async (_req,res) => {
  const q=await pool.query("SELECT commodity,grade,rate,unit,effective_at FROM company_rates WHERE active=true ORDER BY commodity,grade");
  res.json(q.rows);
}));

app.post("/api/stock-offers", auth, asyncRoute(async (req,res) => {
  const { commodity,variety,quality,quantityMt,hsnCode,askingPrice,stockLocation,deliveryMode,notes }=req.body || {};
  if (!commodity || !quantityMt || Number(quantityMt)<=0 || !stockLocation)
    return res.status(400).json({ error:"Commodity, valid quantity and stock location are required" });
  if (!["company_godown","seller_location_inspection"].includes(deliveryMode))
    return res.status(400).json({ error:"Select a valid inspection/delivery option" });
  const q=await pool.query(
    "INSERT INTO stock_offers(seller_id,commodity,variety,quality,quantity_mt,hsn_code,asking_price,stock_location,delivery_mode,notes) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *",
    [req.user.id,commodity,variety || null,quality || null,quantityMt,hsnCode || null,askingPrice || null,stockLocation,deliveryMode,notes || null]);
  res.status(201).json(q.rows[0]);
}));

app.get("/api/stock-offers", auth, asyncRoute(async (req,res) => {
  const q=await pool.query("SELECT id,commodity,variety,quality,quantity_mt,asking_price,stock_location,delivery_mode,status,created_at FROM stock_offers WHERE seller_id=$1 ORDER BY created_at DESC",[req.user.id]);
  res.json(q.rows);
}));
app.get("/api/orders", auth, asyncRoute(async (req,res) => {
  const q=await pool.query("SELECT id,offer_id,order_status,vehicle_number,loading_quantity_mt,arrival_at,received_quantity_mt,quality_result,grn_number,created_at FROM orders WHERE seller_id=$1 ORDER BY created_at DESC",[req.user.id]);
  res.json(q.rows);
}));
app.get("/api/payments", auth, asyncRoute(async (req,res) => {
  const q=await pool.query("SELECT id,order_id,amount,payment_status,reference_number,paid_at,created_at FROM payments WHERE seller_id=$1 ORDER BY created_at DESC",[req.user.id]);
  res.json(q.rows);
}));
app.use((err,_req,res,_next) => {
  console.error(err);
  if (err.code === "23505") return res.status(409).json({ error:"Phone number is already registered" });
  res.status(500).json({ error:"Server error" });
});
const port=process.env.PORT || 10000;
init().then(()=>app.listen(port,"0.0.0.0",()=>console.log("Avani Feeds API listening on "+port)))
  .catch(err=>{ console.error("Database initialization failed",err); process.exit(1); });
