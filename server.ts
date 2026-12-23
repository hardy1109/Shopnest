import bcrypt from 'bcryptjs';
import crypto from 'crypto';
import dotenv from 'dotenv';
import express, { NextFunction, Request, Response } from 'express';
import fs from 'fs';
import http from 'http';
import jwt from 'jsonwebtoken';
import path from 'path';
import Stripe from 'stripe';
import { createServer as createViteServer } from 'vite';
import {
  AnalyticsEventRow,
  db,
  initDatabase,
  OrderItemRow,
  OrderRow,
  ProductRow,
  UserRow,
} from './server/db.ts';
import { realtimeHub } from './server/realtime.ts';

dotenv.config();
initDatabase();

const PORT = Number(process.env.PORT) || 3000;
const BCRYPT_ROUNDS = 12;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const stripeSecretKey = process.env.STRIPE_SECRET_KEY?.trim() || '';
const stripeWebhookSecret = process.env.STRIPE_WEBHOOK_SECRET?.trim() || '';
const adminPasscodeEnv = process.env.ADMIN_PASSCODE?.trim() || '';

const stripeClient = stripeSecretKey ? new Stripe(stripeSecretKey) : null;

interface AuthPayload {
  sub: string;
  email: string;
  name: string;
  role: 'customer' | 'admin';
}

interface AuthenticatedRequest extends Request {
  user?: AuthPayload;
}

function sanitizeUser(user: UserRow) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    bcryptRounds: user.bcrypt_rounds,
    createdAt: user.created_at,
    lastLoginAt: user.last_login_at,
  };
}

function signToken(payload: AuthPayload): string {
  return jwt.sign(payload, SESSION_SECRET, { expiresIn: '12h' });
}

function verifyTokenFromHeader(req: Request): AuthPayload | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  if (!token) return null;
  try {
    return jwt.verify(token, SESSION_SECRET) as AuthPayload;
  } catch {
    return null;
  }
}

let cachedFirebaseProjectId: string | null | undefined;
function getFirebaseProjectId(): string | null {
  if (cachedFirebaseProjectId !== undefined) return cachedFirebaseProjectId;
  try {
    const cfgPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (fs.existsSync(cfgPath)) {
      const parsed = JSON.parse(fs.readFileSync(cfgPath, 'utf8')) as { projectId?: string };
      cachedFirebaseProjectId = typeof parsed.projectId === 'string' ? parsed.projectId : null;
    } else {
      cachedFirebaseProjectId = null;
    }
  } catch {
    cachedFirebaseProjectId = null;
  }
  return cachedFirebaseProjectId;
}

let cachedGoogleCerts: { certs: Record<string, string>; expiresAt: number } | null = null;
async function getFirebasePublicCerts(): Promise<Record<string, string>> {
  const now = Date.now();
  if (cachedGoogleCerts && now < cachedGoogleCerts.expiresAt) {
    return cachedGoogleCerts.certs;
  }

  const res = await fetch(
    'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com'
  );
  if (!res.ok) {
    throw new Error('Unable to fetch Firebase public certificates.');
  }
  const certs = (await res.json()) as Record<string, string>;
  const cacheControl = res.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const maxAgeMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600_000;
  cachedGoogleCerts = { certs, expiresAt: now + maxAgeMs };
  return certs;
}

async function verifyFirebaseTokenFromHeader(
  req: Request
): Promise<{ uid: string; email: string } | null> {
  const header = req.headers['x-firebase-authorization'];
  const raw = Array.isArray(header) ? header[0] : header;
  if (!raw || !raw.startsWith('Bearer ')) return null;
  const token = raw.slice(7).trim();
  if (!token) return null;

  const projectId = getFirebaseProjectId();
  if (!projectId) return null;

  try {
    const decodedComplete = jwt.decode(token, { complete: true });
    if (
      !decodedComplete ||
      typeof decodedComplete === 'string' ||
      decodedComplete.header.alg !== 'RS256' ||
      !decodedComplete.header.kid
    ) {
      return null;
    }

    const certs = await getFirebasePublicCerts();
    const cert = certs[decodedComplete.header.kid];
    if (!cert) return null;

    const verified = jwt.verify(token, cert, {
      algorithms: ['RS256'],
      audience: projectId,
      issuer: `https://securetoken.google.com/${projectId}`,
    }) as jwt.JwtPayload & { email?: string; email_verified?: boolean };

    if (
      typeof verified.sub === 'string' &&
      verified.sub.length > 0 &&
      typeof verified.email === 'string' &&
      verified.email_verified === true
    ) {
      return { uid: verified.sub, email: verified.email.toLowerCase() };
    }
    return null;
  } catch {
    return null;
  }
}

function requireAuth(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const decoded = verifyTokenFromHeader(req);
  if (!decoded) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  req.user = decoded;
  next();
}

function requireAdmin(req: AuthenticatedRequest, res: Response, next: NextFunction): void {
  const decoded = verifyTokenFromHeader(req);
  if (!decoded) {
    res.status(401).json({ error: 'Admin authentication required.' });
    return;
  }
  if (decoded.role !== 'admin') {
    res.status(403).json({ error: 'Administrator privileges required.' });
    return;
  }
  req.user = decoded;
  next();
}

function isValidImageUrl(url: string): boolean {
  const trimmed = url.trim();
  if (trimmed.startsWith('/src/assets/')) return true;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

function isValidEmail(email: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function recordAnalyticsEvent(params: {
  sessionId: string;
  userId?: string | null;
  eventType: string;
  path: string;
  productId?: string | null;
  metadata?: Record<string, unknown>;
}): AnalyticsEventRow {
  const row: AnalyticsEventRow = {
    id: `evt_${crypto.randomUUID().slice(0, 10)}`,
    session_id: params.sessionId.slice(0, 64),
    user_id: params.userId ?? null,
    event_type: params.eventType.slice(0, 48),
    path: params.path.slice(0, 128),
    product_id: params.productId ?? null,
    metadata_json: JSON.stringify(params.metadata ?? {}),
    created_at: new Date().toISOString(),
  };

  db.prepare(`
    INSERT INTO analytics_events (
      id, session_id, user_id, event_type, path, product_id, metadata_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    row.id,
    row.session_id,
    row.user_id,
    row.event_type,
    row.path,
    row.product_id,
    row.metadata_json,
    row.created_at
  );

  realtimeHub.broadcast('analytics:event', row, 'admin');
  return row;
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);

  // Stripe Webhook route requires raw body BEFORE express.json()
  app.post('/api/stripe/webhook', express.raw({ type: 'application/json' }), (req, res) => {
    if (!stripeClient || !stripeWebhookSecret) {
      res.status(400).json({ error: 'Stripe webhook secret not configured.' });
      return;
    }

    const sig = req.headers['stripe-signature'];
    if (!sig || typeof sig !== 'string') {
      res.status(400).json({ error: 'Missing Stripe signature header.' });
      return;
    }

    try {
      const event = stripeClient.webhooks.constructEvent(req.body, sig, stripeWebhookSecret);
      if (event.type === 'payment_intent.succeeded') {
        const intent = event.data.object as Stripe.PaymentIntent;
        db.prepare(`
          UPDATE orders SET payment_status = 'paid', updated_at = ?
          WHERE stripe_intent_id = ?
        `).run(new Date().toISOString(), intent.id);
      } else if (event.type === 'charge.refunded') {
        const charge = event.data.object as Stripe.Charge;
        if (typeof charge.payment_intent === 'string') {
          db.prepare(`
            UPDATE orders SET payment_status = 'refunded', updated_at = ?
            WHERE stripe_intent_id = ?
          `).run(new Date().toISOString(), charge.payment_intent);
        }
      }
      res.json({ received: true });
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Webhook verification failed' });
    }
  });

  app.use(express.json({ limit: '1mb' }));

  // ---------------------------------------------------------------------------
  // Gateway & Auth Status
  // ---------------------------------------------------------------------------
  app.get('/api/payments/config', (_req, res) => {
    res.json({
      stripeConfigured: Boolean(stripeClient),
      mode: stripeClient ? 'live' : 'sandbox',
      freeShippingThresholdCents: 1000000,
      taxRate: 0.18,
    });
  });

  app.get('/api/admin/status', (_req, res) => {
    const adminRow = db.prepare("SELECT COUNT(*) as count FROM users WHERE role = 'admin'").get() as {
      count: number;
    };
    res.json({
      adminClaimed: adminRow.count > 0,
      envPasscodeConfigured: Boolean(adminPasscodeEnv),
      stripeMode: stripeClient ? 'live' : 'sandbox',
      bcryptRounds: BCRYPT_ROUNDS,
    });
  });

  // ---------------------------------------------------------------------------
  // Authentication (bcryptjs + JWT Bearer in client memory)
  // ---------------------------------------------------------------------------
  app.get('/api/auth/me', requireAuth, (req: AuthenticatedRequest, res) => {
    if (req.user!.sub === 'env_admin') {
      res.json({
        user: {
          id: 'env_admin',
          name: 'Store Administrator',
          email: req.user!.email,
          role: 'admin',
          bcryptRounds: BCRYPT_ROUNDS,
        },
      });
      return;
    }

    const row = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user!.sub) as UserRow | undefined;
    if (!row) {
      res.status(401).json({ error: 'Account no longer exists.' });
      return;
    }
    res.json({ user: sanitizeUser(row) });
  });

  app.post('/api/auth/register', async (req, res) => {
    const { name, email, password, sessionId } = req.body ?? {};
    if (typeof name !== 'string' || name.trim().length < 2) {
      res.status(400).json({ error: 'Please enter your full name (minimum 2 characters).' });
      return;
    }
    if (typeof email !== 'string' || !isValidEmail(email.trim())) {
      res.status(400).json({ error: 'Please enter a valid email address.' });
      return;
    }
    if (typeof password !== 'string' || password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters.' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const existing = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail);
    if (existing) {
      res.status(409).json({ error: 'An account with this email already exists.' });
      return;
    }

    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const id = `usr_${crypto.randomUUID().slice(0, 10)}`;
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO users (id, name, email, password_hash, role, bcrypt_rounds, created_at, last_login_at)
      VALUES (?, ?, ?, ?, 'customer', ?, ?, ?)
    `).run(id, name.trim(), normalizedEmail, passwordHash, BCRYPT_ROUNDS, now, now);

    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow;
    const safeUser = sanitizeUser(user);

    recordAnalyticsEvent({
      sessionId: typeof sessionId === 'string' ? sessionId : 'web',
      userId: id,
      eventType: 'user_registered',
      path: '/account',
      metadata: { name: safeUser.name, bcryptRounds: BCRYPT_ROUNDS },
    });
    realtimeHub.broadcast('user:registered', safeUser, 'admin');

    const token = signToken({
      sub: id,
      email: safeUser.email,
      name: safeUser.name,
      role: 'customer',
    });

    res.status(201).json({ token, user: safeUser });
  });

  app.post('/api/auth/login', async (req, res) => {
    const { email, password, sessionId } = req.body ?? {};
    if (typeof email !== 'string' || typeof password !== 'string') {
      res.status(400).json({ error: 'Email and password are required.' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(normalizedEmail) as
      | UserRow
      | undefined;

    if (!user) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const valid = await bcrypt.compare(password, user.password_hash);
    if (!valid) {
      res.status(401).json({ error: 'Invalid email or password.' });
      return;
    }

    const now = new Date().toISOString();
    db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(now, user.id);

    const safeUser = sanitizeUser({ ...user, last_login_at: now });
    recordAnalyticsEvent({
      sessionId: typeof sessionId === 'string' ? sessionId : 'web',
      userId: user.id,
      eventType: 'user_login',
      path: '/account',
      metadata: { role: user.role },
    });

    const token = signToken({
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
    });

    res.json({ token, user: safeUser });
  });

  // One-time atomic first-run admin claim (when ADMIN_PASSCODE is unset and no admin exists yet)
  app.post('/api/admin/claim', async (req, res) => {
    if (adminPasscodeEnv) {
      res.status(403).json({
        error: 'Admin passcode is managed via environment configuration.',
      });
      return;
    }

    const existingAdmin = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
    if (existingAdmin) {
      res.status(403).json({
        error: 'Store administrator has already been claimed. Please sign in with your admin credentials.',
      });
      return;
    }

    const { name, email, password } = req.body ?? {};
    if (typeof name !== 'string' || name.trim().length < 2) {
      res.status(400).json({ error: 'Admin name must be at least 2 characters.' });
      return;
    }
    if (typeof email !== 'string' || !isValidEmail(email.trim())) {
      res.status(400).json({ error: 'Please provide a valid admin email.' });
      return;
    }
    if (typeof password !== 'string' || password.length < 8) {
      res.status(400).json({ error: 'Admin password must be at least 8 characters.' });
      return;
    }

    const normalizedEmail = email.trim().toLowerCase();
    const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
    const now = new Date().toISOString();

    const claimTx = db.transaction(() => {
      const checkAdmin = db.prepare("SELECT id FROM users WHERE role = 'admin' LIMIT 1").get();
      if (checkAdmin) {
        throw new Error('ALREADY_CLAIMED');
      }

      const existingEmail = db.prepare('SELECT id FROM users WHERE email = ?').get(normalizedEmail) as
        | { id: string }
        | undefined;

      if (existingEmail) {
        db.prepare(`
          UPDATE users
          SET name = ?, password_hash = ?, role = 'admin', bcrypt_rounds = ?, last_login_at = ?
          WHERE id = ?
        `).run(name.trim(), passwordHash, BCRYPT_ROUNDS, now, existingEmail.id);
        return existingEmail.id;
      }

      const id = `usr_${crypto.randomUUID().slice(0, 10)}`;
      db.prepare(`
        INSERT INTO users (id, name, email, password_hash, role, bcrypt_rounds, created_at, last_login_at)
        VALUES (?, ?, ?, ?, 'admin', ?, ?, ?)
      `).run(id, name.trim(), normalizedEmail, passwordHash, BCRYPT_ROUNDS, now, now);
      return id;
    });

    try {
      const adminId = claimTx();
      const user = db.prepare('SELECT * FROM users WHERE id = ?').get(adminId) as UserRow;
      const safeUser = sanitizeUser(user);
      const token = signToken({
        sub: adminId,
        email: safeUser.email,
        name: safeUser.name,
        role: 'admin',
      });
      res.status(201).json({ token, user: safeUser });
    } catch (err) {
      if (err instanceof Error && err.message === 'ALREADY_CLAIMED') {
        res.status(403).json({ error: 'Store administrator was already claimed.' });
        return;
      }
      throw err;
    }
  });

  app.post('/api/admin/passcode-login', (req, res) => {
    if (!adminPasscodeEnv) {
      res.status(400).json({ error: 'Environment admin passcode is not configured.' });
      return;
    }
    const { passcode } = req.body ?? {};
    if (typeof passcode !== 'string') {
      res.status(400).json({ error: 'Passcode is required.' });
      return;
    }

    const a = Buffer.from(passcode);
    const b = Buffer.from(adminPasscodeEnv);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      res.status(401).json({ error: 'Invalid admin passcode.' });
      return;
    }

    const token = signToken({
      sub: 'env_admin',
      email: 'admin@shopnest.local',
      name: 'Store Administrator',
      role: 'admin',
    });

    res.json({
      token,
      user: {
        id: 'env_admin',
        name: 'Store Administrator',
        email: 'admin@shopnest.local',
        role: 'admin',
        bcryptRounds: BCRYPT_ROUNDS,
      },
    });
  });

  // ---------------------------------------------------------------------------
  // Storefront Catalog & Real-Time Analytics Tracking
  // ---------------------------------------------------------------------------
  app.get('/api/products', (_req, res) => {
    const rows = db
      .prepare("SELECT * FROM products WHERE status = 'active' ORDER BY updated_at DESC, name ASC")
      .all() as ProductRow[];
    res.json({ products: rows });
  });

  app.post('/api/analytics/track', (req, res) => {
    const { sessionId, eventType, path: eventPath, productId, metadata } = req.body ?? {};
    if (typeof sessionId !== 'string' || typeof eventType !== 'string') {
      res.status(400).json({ error: 'sessionId and eventType are required.' });
      return;
    }

    const allowedEvents = new Set([
      'page_view',
      'product_view',
      'add_to_cart',
      'remove_from_cart',
      'checkout_started',
    ]);
    if (!allowedEvents.has(eventType)) {
      res.status(400).json({ error: 'Unsupported analytics event type.' });
      return;
    }

    const auth = verifyTokenFromHeader(req);
    const event = recordAnalyticsEvent({
      sessionId,
      userId: auth?.sub && auth.sub !== 'env_admin' ? auth.sub : null,
      eventType,
      path: typeof eventPath === 'string' ? eventPath : '/',
      productId: typeof productId === 'string' ? productId : null,
      metadata: typeof metadata === 'object' && metadata !== null ? metadata : {},
    });

    res.status(201).json({ eventId: event.id });
  });

  // ---------------------------------------------------------------------------
  // Stripe PaymentIntent & Order Checkout
  // ---------------------------------------------------------------------------
  app.post('/api/checkout/create-payment-intent', async (req, res) => {
    const { items } = req.body ?? {};
    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: 'Your bag is empty.' });
      return;
    }

    let subtotalCents = 0;
    const validatedItems: Array<{ product: ProductRow; quantity: number }> = [];

    for (const entry of items) {
      if (!entry || typeof entry.productId !== 'string' || !Number.isInteger(entry.quantity) || entry.quantity < 1) {
        res.status(400).json({ error: 'Invalid cart item quantity.' });
        return;
      }
      const product = db
        .prepare("SELECT * FROM products WHERE id = ? AND status = 'active'")
        .get(entry.productId) as ProductRow | undefined;

      if (!product) {
        res.status(404).json({ error: 'One or more products are no longer available.' });
        return;
      }
      if (product.stock < entry.quantity) {
        res.status(409).json({
          error: `Only ${product.stock} unit(s) of ${product.name} remain in stock.`,
        });
        return;
      }

      subtotalCents += product.price_cents * entry.quantity;
      validatedItems.push({ product, quantity: entry.quantity });
    }

    const shippingCents = subtotalCents >= 1000000 ? 0 : 35000;
    const taxCents = Math.round(subtotalCents * 0.18);
    const totalCents = subtotalCents + shippingCents + taxCents;

    if (stripeClient) {
      try {
        const paymentIntent = await stripeClient.paymentIntents.create({
          amount: totalCents,
          currency: 'inr',
          automatic_payment_methods: { enabled: true },
          metadata: {
            source: 'shopnest_checkout',
            itemCount: String(validatedItems.reduce((sum, i) => sum + i.quantity, 0)),
          },
        });
        res.json({
          mode: 'live',
          intentId: paymentIntent.id,
          clientSecret: paymentIntent.client_secret,
          subtotalCents,
          shippingCents,
          taxCents,
          totalCents,
        });
        return;
      } catch (err) {
        res.status(502).json({
          error: err instanceof Error ? err.message : 'Stripe PaymentIntent initialization failed.',
        });
        return;
      }
    }

    const sandboxIntentId = `pi_test_${crypto.randomBytes(10).toString('hex')}`;
    res.json({
      mode: 'sandbox',
      intentId: sandboxIntentId,
      clientSecret: null,
      subtotalCents,
      shippingCents,
      taxCents,
      totalCents,
    });
  });

  app.post('/api/checkout/confirm', async (req, res) => {
    const {
      items,
      customerName,
      customerEmail,
      shippingAddress,
      intentId,
      cardLast4,
      sessionId,
    } = req.body ?? {};

    if (typeof customerName !== 'string' || customerName.trim().length < 2) {
      res.status(400).json({ error: 'Recipient full name is required.' });
      return;
    }
    if (typeof customerEmail !== 'string' || !isValidEmail(customerEmail.trim())) {
      res.status(400).json({ error: 'Valid contact email is required.' });
      return;
    }
    if (typeof shippingAddress !== 'string' || shippingAddress.trim().length < 8) {
      res.status(400).json({ error: 'Complete shipping address is required.' });
      return;
    }
    if (!Array.isArray(items) || items.length === 0) {
      res.status(400).json({ error: 'Cart cannot be empty.' });
      return;
    }
    if (typeof intentId !== 'string' || intentId.trim().length < 8) {
      res.status(400).json({ error: 'Missing payment intent reference.' });
      return;
    }

    // In live Stripe mode, verify the PaymentIntent directly with Stripe API
    if (stripeClient && !intentId.startsWith('pi_test_')) {
      try {
        const intent = await stripeClient.paymentIntents.retrieve(intentId);
        if (intent.status !== 'succeeded') {
          res.status(402).json({
            error: `Stripe payment is not yet completed (status: ${intent.status}).`,
          });
          return;
        }
      } catch (err) {
        res.status(400).json({
          error: err instanceof Error ? err.message : 'Unable to verify Stripe payment.',
        });
        return;
      }
    }

    const auth = verifyTokenFromHeader(req);
    const userId = auth?.sub && auth.sub !== 'env_admin' ? auth.sub : null;

    const confirmTx = db.transaction(() => {
      let subtotalCents = 0;
      const lineItems: Array<{ product: ProductRow; quantity: number }> = [];

      for (const entry of items) {
        if (!entry || typeof entry.productId !== 'string' || !Number.isInteger(entry.quantity) || entry.quantity < 1) {
          throw new Error('INVALID_ITEM');
        }
        const product = db
          .prepare("SELECT * FROM products WHERE id = ? AND status = 'active'")
          .get(entry.productId) as ProductRow | undefined;

        if (!product) {
          throw new Error('PRODUCT_NOT_FOUND');
        }
        if (product.stock < entry.quantity) {
          throw new Error(`INSUFFICIENT_STOCK:${product.name}:${product.stock}`);
        }

        subtotalCents += product.price_cents * entry.quantity;
        lineItems.push({ product, quantity: entry.quantity });
      }

      const shippingCents = subtotalCents >= 1000000 ? 0 : 35000;
      const taxCents = Math.round(subtotalCents * 0.18);
      const totalCents = subtotalCents + shippingCents + taxCents;

      const orderId = `ord_${crypto.randomUUID().slice(0, 10)}`;
      const countRow = db.prepare('SELECT COUNT(*) as count FROM orders').get() as { count: number };
      const orderNumber = `SN-${1041 + countRow.count}`;
      const now = new Date().toISOString();
      const paymentGateway = stripeClient && !intentId.startsWith('pi_test_') ? 'stripe_live' : 'stripe_test';

      db.prepare(`
        INSERT INTO orders (
          id, order_number, user_id, customer_name, customer_email, shipping_address,
          subtotal_cents, shipping_cents, tax_cents, total_cents,
          payment_gateway, stripe_intent_id, payment_status, fulfillment_status,
          created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'paid', 'Pending', ?, ?)
      `).run(
        orderId,
        orderNumber,
        userId,
        customerName.trim(),
        customerEmail.trim().toLowerCase(),
        shippingAddress.trim(),
        subtotalCents,
        shippingCents,
        taxCents,
        totalCents,
        paymentGateway,
        intentId.trim(),
        now,
        now
      );

      const updatedProducts: ProductRow[] = [];
      const orderItems: OrderItemRow[] = [];

      for (const { product, quantity } of lineItems) {
        const newStock = product.stock - quantity;
        db.prepare('UPDATE products SET stock = ?, updated_at = ? WHERE id = ?').run(
          newStock,
          now,
          product.id
        );

        const oi: OrderItemRow = {
          id: `oi_${crypto.randomUUID().slice(0, 10)}`,
          order_id: orderId,
          product_id: product.id,
          product_name: product.name,
          sku: product.sku,
          quantity,
          unit_price_cents: product.price_cents,
        };

        db.prepare(`
          INSERT INTO order_items (id, order_id, product_id, product_name, sku, quantity, unit_price_cents)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(oi.id, oi.order_id, oi.product_id, oi.product_name, oi.sku, oi.quantity, oi.unit_price_cents);

        orderItems.push(oi);
        const refreshed = db.prepare('SELECT * FROM products WHERE id = ?').get(product.id) as ProductRow;
        updatedProducts.push(refreshed);
      }

      const order = db.prepare('SELECT * FROM orders WHERE id = ?').get(orderId) as OrderRow;
      return { order, orderItems, updatedProducts };
    });

    try {
      const { order, orderItems, updatedProducts } = confirmTx();

      for (const p of updatedProducts) {
        realtimeHub.broadcast('inventory:updated', p);
      }

      const fullOrder = { ...order, items: orderItems };
      realtimeHub.broadcast('order:created', fullOrder, 'admin');

      recordAnalyticsEvent({
        sessionId: typeof sessionId === 'string' ? sessionId : 'web',
        userId,
        eventType: 'checkout_completed',
        path: '/checkout',
        metadata: {
          orderNumber: order.order_number,
          totalCents: order.total_cents,
          paymentGateway: order.payment_gateway,
          cardLast4: typeof cardLast4 === 'string' ? cardLast4.slice(-4) : '4242',
        },
      });

      res.status(201).json({ order: fullOrder });
    } catch (err) {
      if (err instanceof Error) {
        if (err.message.startsWith('INSUFFICIENT_STOCK:')) {
          const [, name, stock] = err.message.split(':');
          res.status(409).json({ error: `Only ${stock} unit(s) of ${name} remain in stock.` });
          return;
        }
        if (err.message === 'PRODUCT_NOT_FOUND' || err.message === 'INVALID_ITEM') {
          res.status(400).json({ error: 'Invalid cart item detected during checkout.' });
          return;
        }
      }
      res.status(500).json({ error: 'Unable to complete order transaction.' });
    }
  });

  app.get('/api/orders/mine', async (req: AuthenticatedRequest, res) => {
    const jwtUser = verifyTokenFromHeader(req);
    const fbUser = await verifyFirebaseTokenFromHeader(req);

    if (!jwtUser && !fbUser) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }

    const orderMap = new Map<string, OrderRow>();

    if (jwtUser) {
      const email = jwtUser.email.toLowerCase();
      const rows = db
        .prepare(
          'SELECT * FROM orders WHERE user_id = ? OR LOWER(customer_email) = ? ORDER BY created_at DESC'
        )
        .all(jwtUser.sub, email) as OrderRow[];
      for (const row of rows) {
        orderMap.set(row.id, row);
      }
    }

    if (fbUser) {
      const rows = db
        .prepare('SELECT * FROM orders WHERE LOWER(customer_email) = ? ORDER BY created_at DESC')
        .all(fbUser.email.toLowerCase()) as OrderRow[];
      for (const row of rows) {
        orderMap.set(row.id, row);
      }
    }

    const combined = Array.from(orderMap.values()).sort((a, b) =>
      b.created_at.localeCompare(a.created_at)
    );

    const getItems = db.prepare('SELECT * FROM order_items WHERE order_id = ?');
    const enriched = combined.map((o) => ({
      ...o,
      items: getItems.all(o.id) as OrderItemRow[],
    }));
    res.json({ orders: enriched });
  });

  app.get('/api/wishlist', requireAuth, (req: AuthenticatedRequest, res) => {
    const rows = db
      .prepare(`
        SELECT w.product_id
        FROM wishlists w
        INNER JOIN products p ON p.id = w.product_id
        WHERE w.user_id = ? AND p.status = 'active'
        ORDER BY w.created_at DESC
      `)
      .all(req.user!.sub) as Array<{ product_id: string }>;
    res.json({ productIds: rows.map((r) => r.product_id) });
  });

  app.post('/api/wishlist/:productId', requireAuth, (req: AuthenticatedRequest, res) => {
    const productId = String(req.params.productId || '').trim();
    if (!productId || productId.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(productId)) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }

    const product = db
      .prepare("SELECT id FROM products WHERE id = ? AND status = 'active'")
      .get(productId) as { id: string } | undefined;
    if (!product) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    db.prepare(
      'INSERT OR IGNORE INTO wishlists (user_id, product_id, created_at) VALUES (?, ?, ?)'
    ).run(req.user!.sub, productId, new Date().toISOString());

    const rows = db
      .prepare(`
        SELECT w.product_id
        FROM wishlists w
        INNER JOIN products p ON p.id = w.product_id
        WHERE w.user_id = ? AND p.status = 'active'
        ORDER BY w.created_at DESC
      `)
      .all(req.user!.sub) as Array<{ product_id: string }>;
    res.status(201).json({ productIds: rows.map((r) => r.product_id) });
  });

  app.delete('/api/wishlist/:productId', requireAuth, (req: AuthenticatedRequest, res) => {
    const productId = String(req.params.productId || '').trim();
    if (!productId || productId.length > 128 || !/^[a-zA-Z0-9_-]+$/.test(productId)) {
      res.status(400).json({ error: 'Invalid product ID.' });
      return;
    }

    db.prepare('DELETE FROM wishlists WHERE user_id = ? AND product_id = ?').run(
      req.user!.sub,
      productId
    );

    const rows = db
      .prepare(`
        SELECT w.product_id
        FROM wishlists w
        INNER JOIN products p ON p.id = w.product_id
        WHERE w.user_id = ? AND p.status = 'active'
        ORDER BY w.created_at DESC
      `)
      .all(req.user!.sub) as Array<{ product_id: string }>;
    res.json({ productIds: rows.map((r) => r.product_id) });
  });

  // ---------------------------------------------------------------------------
  // Admin Protected Routes (Inventory, Orders, User Analytics)
  // ---------------------------------------------------------------------------
  app.get('/api/admin/overview', requireAdmin, (_req, res) => {
    const kpiRow = db
      .prepare(`
        SELECT
          COALESCE(SUM(CASE WHEN fulfillment_status != 'Cancelled' THEN total_cents ELSE 0 END), 0) as gross_revenue_cents,
          COUNT(*) as total_orders,
          COALESCE(AVG(CASE WHEN fulfillment_status != 'Cancelled' THEN total_cents END), 0) as avg_order_cents
        FROM orders
      `)
      .get() as { gross_revenue_cents: number; total_orders: number; avg_order_cents: number };

    const lowStockRow = db
      .prepare("SELECT COUNT(*) as count FROM products WHERE status = 'active' AND stock <= low_stock_threshold")
      .get() as { count: number };

    const userCountRow = db.prepare('SELECT COUNT(*) as count FROM users').get() as { count: number };

    // 7-day revenue & order series
    const days: Array<{ date: string; label: string; revenueCents: number; orders: number }> = [];
    const now = new Date();
    for (let i = 6; i >= 0; i--) {
      const d = new Date(now.getTime() - i * 86400_000);
      const isoDay = d.toISOString().slice(0, 10);
      const label = d.toLocaleDateString('en-IN', { month: 'short', day: 'numeric' });
      const row = db
        .prepare(`
          SELECT
            COALESCE(SUM(CASE WHEN fulfillment_status != 'Cancelled' THEN total_cents ELSE 0 END), 0) as revenue_cents,
            COUNT(*) as orders
          FROM orders
          WHERE substr(created_at, 1, 10) = ?
        `)
        .get(isoDay) as { revenue_cents: number; orders: number };

      days.push({
        date: isoDay,
        label,
        revenueCents: row.revenue_cents,
        orders: row.orders,
      });
    }

    const recentEvents = db
      .prepare('SELECT * FROM analytics_events ORDER BY created_at DESC LIMIT 30')
      .all() as AnalyticsEventRow[];

    res.json({
      kpis: {
        grossRevenueCents: kpiRow.gross_revenue_cents,
        totalOrders: kpiRow.total_orders,
        avgOrderCents: Math.round(kpiRow.avg_order_cents),
        lowStockCount: lowStockRow.count,
        registeredUsers: userCountRow.count,
        presence: realtimeHub.getPresenceCounts(),
      },
      revenueSeries: days,
      recentEvents,
      gateway: {
        stripeMode: stripeClient ? 'live' : 'sandbox',
        webhookConfigured: Boolean(stripeWebhookSecret),
        bcryptRounds: BCRYPT_ROUNDS,
      },
    });
  });

  app.get('/api/admin/products', requireAdmin, (_req, res) => {
    const products = db.prepare('SELECT * FROM products ORDER BY updated_at DESC, name ASC').all() as ProductRow[];
    res.json({ products });
  });

  app.post('/api/admin/products', requireAdmin, (req, res) => {
    const {
      sku,
      name,
      category,
      priceCents,
      stock,
      lowStockThreshold,
      material,
      dimensions,
      description,
      imageUrl,
    } = req.body ?? {};

    if (typeof sku !== 'string' || sku.trim().length < 2) {
      res.status(400).json({ error: 'SKU is required.' });
      return;
    }
    if (typeof name !== 'string' || name.trim().length < 2) {
      res.status(400).json({ error: 'Product name is required.' });
      return;
    }
    if (typeof category !== 'string' || category.trim().length < 2) {
      res.status(400).json({ error: 'Category is required.' });
      return;
    }
    if (!Number.isInteger(priceCents) || priceCents < 100) {
      res.status(400).json({ error: 'Price must be at least ₹1.00 (100 paise).' });
      return;
    }
    if (!Number.isInteger(stock) || stock < 0) {
      res.status(400).json({ error: 'Stock must be a non-negative integer.' });
      return;
    }

    const safeImageUrl =
      typeof imageUrl === 'string' && isValidImageUrl(imageUrl)
        ? imageUrl.trim()
        : '/src/assets/images/prod_ceramic_kettle_1795966913365.jpg';

    const existingSku = db.prepare('SELECT id FROM products WHERE sku = ?').get(sku.trim().toUpperCase());
    if (existingSku) {
      res.status(409).json({ error: 'A product with this SKU already exists.' });
      return;
    }

    const id = `prod_${crypto.randomUUID().slice(0, 8)}`;
    const now = new Date().toISOString();

    db.prepare(`
      INSERT INTO products (
        id, sku, name, category, price_cents, stock, low_stock_threshold,
        status, material, dimensions, description, image_url, updated_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
    `).run(
      id,
      sku.trim().toUpperCase(),
      name.trim(),
      category.trim(),
      priceCents,
      stock,
      Number.isInteger(lowStockThreshold) ? lowStockThreshold : 5,
      typeof material === 'string' && material.trim() ? material.trim() : 'Architectural Grade',
      typeof dimensions === 'string' && dimensions.trim() ? dimensions.trim() : 'Standard Edition',
      typeof description === 'string' && description.trim()
        ? description.trim()
        : 'Precision-crafted homeware object from the ShopNest catalog.',
      safeImageUrl,
      now
    );

    const created = db.prepare('SELECT * FROM products WHERE id = ?').get(id) as ProductRow;
    realtimeHub.broadcast('inventory:updated', created);
    res.status(201).json({ product: created });
  });

  app.patch('/api/admin/products/:id', requireAdmin, (req, res) => {
    const { id } = req.params;
    const existing = db.prepare('SELECT * FROM products WHERE id = ?').get(id) as ProductRow | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    const { name, category, priceCents, stock, lowStockThreshold, status, material, dimensions, description } =
      req.body ?? {};

    const nextName = typeof name === 'string' && name.trim() ? name.trim() : existing.name;
    const nextCategory = typeof category === 'string' && category.trim() ? category.trim() : existing.category;
    const nextPrice =
      Number.isInteger(priceCents) && priceCents >= 100 ? priceCents : existing.price_cents;
    const nextStock = Number.isInteger(stock) && stock >= 0 ? stock : existing.stock;
    const nextThreshold =
      Number.isInteger(lowStockThreshold) && lowStockThreshold >= 0
        ? lowStockThreshold
        : existing.low_stock_threshold;
    const nextStatus =
      status === 'active' || status === 'draft' || status === 'archived' ? status : existing.status;
    const nextMaterial =
      typeof material === 'string' && material.trim() ? material.trim() : existing.material;
    const nextDimensions =
      typeof dimensions === 'string' && dimensions.trim() ? dimensions.trim() : existing.dimensions;
    const nextDescription =
      typeof description === 'string' && description.trim() ? description.trim() : existing.description;

    const now = new Date().toISOString();

    db.prepare(`
      UPDATE products
      SET name = ?, category = ?, price_cents = ?, stock = ?, low_stock_threshold = ?,
          status = ?, material = ?, dimensions = ?, description = ?, updated_at = ?
      WHERE id = ?
    `).run(
      nextName,
      nextCategory,
      nextPrice,
      nextStock,
      nextThreshold,
      nextStatus,
      nextMaterial,
      nextDimensions,
      nextDescription,
      now,
      id
    );

    const updated = db.prepare('SELECT * FROM products WHERE id = ?').get(id) as ProductRow;
    realtimeHub.broadcast('inventory:updated', updated);
    res.json({ product: updated });
  });

  app.delete('/api/admin/products/:id', requireAdmin, (req, res) => {
    const { id } = req.params;
    const existing = db.prepare('SELECT id FROM products WHERE id = ?').get(id);
    if (!existing) {
      res.status(404).json({ error: 'Product not found.' });
      return;
    }

    db.prepare('DELETE FROM products WHERE id = ?').run(id);
    realtimeHub.broadcast('inventory:deleted', { id });
    res.json({ deleted: true, id });
  });

  app.get('/api/admin/orders', requireAdmin, (_req, res) => {
    const orders = db.prepare('SELECT * FROM orders ORDER BY created_at DESC').all() as OrderRow[];
    const getItems = db.prepare('SELECT * FROM order_items WHERE order_id = ?');
    const enriched = orders.map((o) => ({
      ...o,
      items: getItems.all(o.id) as OrderItemRow[],
    }));
    res.json({ orders: enriched });
  });

  app.patch('/api/admin/orders/:id', requireAdmin, (req, res) => {
    const { id } = req.params;
    const { fulfillmentStatus } = req.body ?? {};
    const validStatuses = ['Pending', 'Processing', 'Shipped', 'Delivered', 'Cancelled'];
    if (!validStatuses.includes(fulfillmentStatus)) {
      res.status(400).json({ error: 'Invalid fulfillment status.' });
      return;
    }

    const existing = db.prepare('SELECT * FROM orders WHERE id = ?').get(id) as OrderRow | undefined;
    if (!existing) {
      res.status(404).json({ error: 'Order not found.' });
      return;
    }

    const now = new Date().toISOString();
    const updateTx = db.transaction(() => {
      const nextPaymentStatus =
        fulfillmentStatus === 'Cancelled' ? 'refunded' : existing.payment_status === 'refunded' ? 'paid' : existing.payment_status;

      db.prepare(`
        UPDATE orders
        SET fulfillment_status = ?, payment_status = ?, updated_at = ?
        WHERE id = ?
      `).run(fulfillmentStatus, nextPaymentStatus, now, id);

      // Restore stock if transitioning to Cancelled from a non-cancelled state
      const restoredProducts: ProductRow[] = [];
      if (fulfillmentStatus === 'Cancelled' && existing.fulfillment_status !== 'Cancelled') {
        const items = db.prepare('SELECT * FROM order_items WHERE order_id = ?').all(id) as OrderItemRow[];
        for (const item of items) {
          db.prepare('UPDATE products SET stock = stock + ?, updated_at = ? WHERE id = ?').run(
            item.quantity,
            now,
            item.product_id
          );
          const p = db.prepare('SELECT * FROM products WHERE id = ?').get(item.product_id) as ProductRow | undefined;
          if (p) restoredProducts.push(p);
        }
      }

      const updatedOrder = db.prepare('SELECT * FROM orders WHERE id = ?').get(id) as OrderRow;
      const items = db.prepare('SELECT * FROM order_items WHERE order_id = ?').all(id) as OrderItemRow[];
      return { order: { ...updatedOrder, items }, restoredProducts };
    });

    const { order, restoredProducts } = updateTx();
    for (const p of restoredProducts) {
      realtimeHub.broadcast('inventory:updated', p);
    }
    realtimeHub.broadcast('order:updated', order, 'admin');
    res.json({ order });
  });

  app.get('/api/admin/analytics', requireAdmin, (_req, res) => {
    const funnelRows = db
      .prepare(`
        SELECT event_type, COUNT(DISTINCT session_id) as unique_sessions, COUNT(*) as total_events
        FROM analytics_events
        GROUP BY event_type
      `)
      .all() as Array<{ event_type: string; unique_sessions: number; total_events: number }>;

    const topProducts = db
      .prepare(`
        SELECT
          p.id,
          p.name,
          p.sku,
          p.category,
          p.stock,
          SUM(CASE WHEN e.event_type = 'product_view' THEN 1 ELSE 0 END) as views,
          SUM(CASE WHEN e.event_type = 'add_to_cart' THEN 1 ELSE 0 END) as cart_adds
        FROM products p
        LEFT JOIN analytics_events e ON e.product_id = p.id
        GROUP BY p.id
        ORDER BY views DESC, cart_adds DESC
      `)
      .all();

    const users = db
      .prepare(`
        SELECT id, name, email, role, bcrypt_rounds, created_at, last_login_at
        FROM users
        ORDER BY created_at DESC
      `)
      .all() as Array<Omit<UserRow, 'password_hash'>>;

    const recentEvents = db
      .prepare('SELECT * FROM analytics_events ORDER BY created_at DESC LIMIT 40')
      .all() as AnalyticsEventRow[];

    res.json({
      funnel: funnelRows,
      topProducts,
      users: users.map((u) => ({
        id: u.id,
        name: u.name,
        email: u.email,
        role: u.role,
        bcryptRounds: u.bcrypt_rounds,
        createdAt: u.created_at,
        lastLoginAt: u.last_login_at,
      })),
      recentEvents,
      presence: realtimeHub.getPresenceCounts(),
    });
  });

  // ---------------------------------------------------------------------------
  // Frontend Serving (Vite Dev Middleware or Production Static Dist)
  // ---------------------------------------------------------------------------
  const isProd = process.env.NODE_ENV === 'production';
  if (isProd) {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const httpServer = http.createServer(app);
  realtimeHub.init(httpServer);

  httpServer.listen(PORT, '0.0.0.0', () => {
    console.log(`ShopNest full-stack server running on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start ShopNest server:', err);
  process.exit(1);
});
