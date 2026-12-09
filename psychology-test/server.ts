import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE_NAME = 'dassy_sid';
const SESSION_TTL_MS = 48 * 60 * 60 * 1000; // 48 hours
const BUYER_MAX_USES = 2;
const MODULE_MAX_RETRIES = 3;
const DATA_DIR = path.resolve(__dirname, 'data');
const STORE_PATH = path.resolve(DATA_DIR, 'access-store.json');

interface ScryptRecord {
  salt: string;
  hash: string;
}

interface BuyerCodeRecord {
  id: string;
  labelMasked: string;
  salt: string;
  hash: string;
  usesUsed: number;
  maxUses: number;
  active: boolean;
  createdAt: string;
  updatedAt: string;
}

interface EnvUsageRecord {
  id: string;
  labelMasked: string;
  usesUsed: number;
  maxUses: number;
  updatedAt: string;
}

interface SessionRecord {
  tokenHash: string;
  role: 'admin' | 'buyer';
  codeId: string | null;
  source: 'env' | 'store' | 'admin';
  createdAt: number;
  expiresAt: number;
  completed: boolean;
  moduleRetries: Record<string, number>;
}

interface AccessStore {
  buyerCodes: BuyerCodeRecord[];
  envBuyerUsage: Record<string, EnvUsageRecord>;
  sessions: Record<string, SessionRecord>;
}

function emptyStore(): AccessStore {
  return {
    buyerCodes: [],
    envBuyerUsage: {},
    sessions: {},
  };
}

function ensureStoreLoaded(): AccessStore {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(STORE_PATH)) {
    return emptyStore();
  }
  try {
    const raw = fs.readFileSync(STORE_PATH, 'utf8');
    const parsed = JSON.parse(raw) as Partial<AccessStore>;
    return {
      buyerCodes: Array.isArray(parsed.buyerCodes) ? parsed.buyerCodes : [],
      envBuyerUsage: parsed.envBuyerUsage && typeof parsed.envBuyerUsage === 'object' ? parsed.envBuyerUsage : {},
      sessions: parsed.sessions && typeof parsed.sessions === 'object' ? parsed.sessions : {},
    };
  } catch {
    return emptyStore();
  }
}

let store: AccessStore = ensureStoreLoaded();
let writeChain: Promise<void> = Promise.resolve();

function persistStore(snapshot: AccessStore): Promise<void> {
  const serialized = JSON.stringify(snapshot, null, 2);
  writeChain = writeChain.then(async () => {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpPath = `${STORE_PATH}.${process.pid}.${Date.now()}.tmp`;
    await fs.promises.writeFile(tmpPath, serialized, { encoding: 'utf8', mode: 0o600 });
    await fs.promises.rename(tmpPath, STORE_PATH);
  });
  return writeChain;
}

function pruneExpiredSessions(s: AccessStore): boolean {
  const now = Date.now();
  let changed = false;
  for (const [key, sess] of Object.entries(s.sessions)) {
    if (!sess || typeof sess.expiresAt !== 'number' || sess.expiresAt <= now) {
      delete s.sessions[key];
      changed = true;
    }
  }
  return changed;
}

function hashSecretScrypt(secret: string): ScryptRecord {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(secret, salt, 64).toString('hex');
  return { salt, hash };
}

function verifySecretScrypt(candidate: string, rec: ScryptRecord | null | undefined): boolean {
  if (!rec || !rec.salt || !rec.hash) return false;
  const derived = crypto.scryptSync(candidate, rec.salt, 64);
  const stored = Buffer.from(rec.hash, 'hex');
  if (derived.length !== stored.length) return false;
  return crypto.timingSafeEqual(derived, stored);
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const ha = crypto.createHash('sha256').update(a).digest();
  const hb = crypto.createHash('sha256').update(b).digest();
  return crypto.timingSafeEqual(ha, hb);
}

function maskCode(code: string): string {
  const trimmed = code.trim();
  if (trimmed.length <= 4) return '****';
  return `${trimmed.slice(0, 2)}***${trimmed.slice(-2)}`;
}

function computeEnvBuyerId(code: string): string {
  return 'env_' + crypto.createHash('sha256').update(`dassy_buyer_v1:${code}`).digest('hex').slice(0, 20);
}

function getEnvAdminCode(): string {
  return (process.env.DASSY_ADMIN_CODE || '').trim();
}

function getEnvBuyerCodes(): string[] {
  const raw = (process.env.DASSY_BUYER_CODES || '').trim();
  if (!raw) return [];
  return raw
    .split(/[\n,]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parseCookies(req: Request): Record<string, string> {
  const out: Record<string, string> = {};
  const header = req.headers.cookie;
  if (!header) return out;
  const parts = header.split(';');
  for (const part of parts) {
    const idx = part.indexOf('=');
    if (idx <= 0) continue;
    const key = part.slice(0, idx).trim();
    const rawVal = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(rawVal);
    } catch {
      out[key] = rawVal;
    }
  }
  return out;
}

function isRequestSecure(req: Request): boolean {
  if (req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https';
}

function setSessionCookie(res: Response, req: Request, rawToken: string, maxAgeMs: number): void {
  const secure = isRequestSecure(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}`,
    'Path=/',
    'HttpOnly',
    `Max-Age=${Math.floor(maxAgeMs / 1000)}`,
  ];
  if (secure) {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function clearSessionCookie(res: Response, req: Request): void {
  const secure = isRequestSecure(req);
  const parts = [
    `${SESSION_COOKIE_NAME}=`,
    'Path=/',
    'HttpOnly',
    'Max-Age=0',
  ];
  if (secure) {
    parts.push('SameSite=None', 'Secure', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
}

function hashToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

function defaultModuleRetries(): Record<string, number> {
  return { '0': 0, '1': 0, '2': 0, '3': 0, '4': 0, '5': 0 };
}

function getClientIp(req: Request): string {
  const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
  return fwd || req.ip || 'unknown';
}

const failedAttempts = new Map<string, { count: number; resetAt: number }>();

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = failedAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    return true;
  }
  return entry.count < 25;
}

function recordFailedAttempt(ip: string): void {
  const now = Date.now();
  const entry = failedAttempts.get(ip);
  if (!entry || entry.resetAt <= now) {
    failedAttempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
  } else {
    entry.count += 1;
  }
}

function verifyCsrfHeaderAndOrigin(req: Request, res: Response, next: NextFunction): void {
  const custom = String(req.headers['x-requested-with'] || '');
  if (custom !== 'DASSY-Assessment') {
    res.status(403).json({ ok: false, message: 'Invalid request header.' });
    return;
  }
  const origin = req.headers.origin;
  if (origin) {
    try {
      const originHost = new URL(origin).host;
      const targetHost = String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
      if (targetHost && originHost !== targetHost) {
        res.status(403).json({ ok: false, message: 'Origin mismatch.' });
        return;
      }
    } catch {
      res.status(403).json({ ok: false, message: 'Invalid origin.' });
      return;
    }
  }
  next();
}

function getAuthenticatedSession(req: Request): SessionRecord | null {
  pruneExpiredSessions(store);
  const cookies = parseCookies(req);
  const rawToken = cookies[SESSION_COOKIE_NAME];
  if (!rawToken || rawToken.length < 16) return null;
  const key = hashToken(rawToken);
  const sess = store.sessions[key];
  if (!sess || sess.expiresAt <= Date.now()) {
    return null;
  }
  return sess;
}

function getQuotaForSession(sess: SessionRecord): { usesUsed: number; maxUses: number | null; remainingUses: number | null } {
  if (sess.role === 'admin') {
    return { usesUsed: 0, maxUses: null, remainingUses: null };
  }
  if (sess.source === 'env' && sess.codeId) {
    const rec = store.envBuyerUsage[sess.codeId];
    const usesUsed = rec ? rec.usesUsed : 1;
    const maxUses = rec ? rec.maxUses : BUYER_MAX_USES;
    return { usesUsed, maxUses, remainingUses: Math.max(0, maxUses - usesUsed) };
  }
  if (sess.source === 'store' && sess.codeId) {
    const rec = store.buyerCodes.find((b) => b.id === sess.codeId);
    const usesUsed = rec ? rec.usesUsed : 1;
    const maxUses = rec ? rec.maxUses : BUYER_MAX_USES;
    return { usesUsed, maxUses, remainingUses: Math.max(0, maxUses - usesUsed) };
  }
  return { usesUsed: 1, maxUses: BUYER_MAX_USES, remainingUses: 1 };
}

function formatSessionResponse(sess: SessionRecord) {
  const quota = getQuotaForSession(sess);
  return {
    authenticated: true,
    ok: true,
    role: sess.role,
    usesUsed: quota.usesUsed,
    maxUses: quota.maxUses,
    remainingUses: quota.remainingUses,
    expiresAt: sess.expiresAt,
    moduleRetries: sess.moduleRetries || defaultModuleRetries(),
    maxModuleRetries: sess.role === 'admin' ? null : MODULE_MAX_RETRIES,
    completed: Boolean(sess.completed),
  };
}

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);
  app.use(express.json({ limit: '64kb' }));

  app.get('/api/access/status', (_req: Request, res: Response) => {
    const envAdmin = getEnvAdminCode();
    const envBuyers = getEnvBuyerCodes();
    const adminConfigured = Boolean(envAdmin);
    const buyerCodesConfigured = envBuyers.length > 0 || store.buyerCodes.some((b) => b.active);
    res.json({
      adminConfigured,
      hasEnvAdmin: Boolean(envAdmin),
      buyerCodesConfigured,
      maxUsesPerBuyerCode: BUYER_MAX_USES,
      maxRetriesPerModule: MODULE_MAX_RETRIES,
      sessionHours: Math.round(SESSION_TTL_MS / (60 * 60 * 1000)),
    });
  });

  app.get('/api/access/session', async (req: Request, res: Response) => {
    const changed = pruneExpiredSessions(store);
    if (changed) {
      await persistStore(store);
    }
    const sess = getAuthenticatedSession(req);
    if (!sess) {
      const cookies = parseCookies(req);
      if (cookies[SESSION_COOKIE_NAME]) {
        clearSessionCookie(res, req);
      }
      res.json({ authenticated: false });
      return;
    }
    res.json(formatSessionResponse(sess));
  });

  app.post('/api/access/verify', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const ip = getClientIp(req);
    if (!checkRateLimit(ip)) {
      res.status(429).json({
        ok: false,
        errorCode: 'RATE_LIMITED',
        message: 'ကြိုးစားမှု အကြိမ်ရေ များလွန်းနေပါသည်။ မိနစ်အနည်းငယ် စောင့်ပြီးမှ ပြန်လည်ကြိုးစားပါ။',
      });
      return;
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    if (!code || code.length > 128) {
      recordFailedAttempt(ip);
      res.status(400).json({
        ok: false,
        errorCode: 'INVALID_CODE',
        message: 'Access Code မှားယွင်းနေပါသည်။ ပြန်လည်စစ်ဆေးပါ။',
      });
      return;
    }

    pruneExpiredSessions(store);

    // 1. Check Creator/Admin Code (DASSY_ADMIN_CODE)
    const envAdmin = getEnvAdminCode();
    const isAdmin = Boolean(envAdmin) && timingSafeStringEqual(code, envAdmin);

    if (isAdmin) {
      const rawToken = crypto.randomBytes(32).toString('hex');
      const tokenHash = hashToken(rawToken);
      const now = Date.now();
      const sess: SessionRecord = {
        tokenHash,
        role: 'admin',
        codeId: null,
        source: 'admin',
        createdAt: now,
        expiresAt: now + SESSION_TTL_MS,
        completed: false,
        moduleRetries: defaultModuleRetries(),
      };
      store.sessions[tokenHash] = sess;
      await persistStore(store);
      setSessionCookie(res, req, rawToken, SESSION_TTL_MS);
      res.json(formatSessionResponse(sess));
      return;
    }

    // 2. Check Env Buyer Codes
    const envBuyers = getEnvBuyerCodes();
    for (const candidate of envBuyers) {
      if (timingSafeStringEqual(code, candidate)) {
        const envId = computeEnvBuyerId(candidate);
        let usageRec = store.envBuyerUsage[envId];
        if (!usageRec) {
          usageRec = {
            id: envId,
            labelMasked: maskCode(candidate),
            usesUsed: 0,
            maxUses: BUYER_MAX_USES,
            updatedAt: new Date().toISOString(),
          };
          store.envBuyerUsage[envId] = usageRec;
        }
        if (usageRec.usesUsed >= usageRec.maxUses) {
          res.status(403).json({
            ok: false,
            errorCode: 'QUOTA_EXHAUSTED',
            usesUsed: usageRec.usesUsed,
            maxUses: usageRec.maxUses,
            remainingUses: 0,
            message: 'ဤ Access Code ကို အများဆုံး (၂) ကြိမ် အသုံးပြုပြီးဖြစ်ပါသဖြင့် Device/Browser အားလုံးတွင် ထပ်မံဝင်ရောက်ခွင့် ပိတ်သွားပါပြီ။',
          });
          return;
        }

        usageRec.usesUsed += 1;
        usageRec.updatedAt = new Date().toISOString();

        const rawToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = hashToken(rawToken);
        const now = Date.now();
        const sess: SessionRecord = {
          tokenHash,
          role: 'buyer',
          codeId: envId,
          source: 'env',
          createdAt: now,
          expiresAt: now + SESSION_TTL_MS,
          completed: false,
          moduleRetries: defaultModuleRetries(),
        };
        store.sessions[tokenHash] = sess;
        await persistStore(store);
        setSessionCookie(res, req, rawToken, SESSION_TTL_MS);
        res.json(formatSessionResponse(sess));
        return;
      }
    }

    // 3. Check Stored Buyer Codes (scrypt verified)
    for (const buyerRec of store.buyerCodes) {
      if (!buyerRec.active) continue;
      if (verifySecretScrypt(code, buyerRec)) {
        if (buyerRec.usesUsed >= buyerRec.maxUses) {
          res.status(403).json({
            ok: false,
            errorCode: 'QUOTA_EXHAUSTED',
            usesUsed: buyerRec.usesUsed,
            maxUses: buyerRec.maxUses,
            remainingUses: 0,
            message: 'ဤ Access Code ကို အများဆုံး (၂) ကြိမ် အသုံးပြုပြီးဖြစ်ပါသဖြင့် Device/Browser အားလုံးတွင် ထပ်မံဝင်ရောက်ခွင့် ပိတ်သွားပါပြီ။',
          });
          return;
        }

        buyerRec.usesUsed += 1;
        buyerRec.updatedAt = new Date().toISOString();

        const rawToken = crypto.randomBytes(32).toString('hex');
        const tokenHash = hashToken(rawToken);
        const now = Date.now();
        const sess: SessionRecord = {
          tokenHash,
          role: 'buyer',
          codeId: buyerRec.id,
          source: 'store',
          createdAt: now,
          expiresAt: now + SESSION_TTL_MS,
          completed: false,
          moduleRetries: defaultModuleRetries(),
        };
        store.sessions[tokenHash] = sess;
        await persistStore(store);
        setSessionCookie(res, req, rawToken, SESSION_TTL_MS);
        res.json(formatSessionResponse(sess));
        return;
      }
    }

    if (!envAdmin && envBuyers.length === 0 && store.buyerCodes.length === 0) {
      res.status(503).json({
        ok: false,
        errorCode: 'NOT_CONFIGURED',
        message: 'Access Code များ (DASSY_ADMIN_CODE / DASSY_BUYER_CODES) ကို Server Secrets တွင် ထည့်သွင်းထားခြင်း မရှိသေးပါ။',
      });
      return;
    }

    recordFailedAttempt(ip);
    res.status(401).json({
      ok: false,
      errorCode: 'INVALID_CODE',
      message: 'Access Code မှားယွင်းနေပါသည်။ ပြန်လည်စစ်ဆေးပါ။',
    });
  });

  app.post('/api/access/module-retry', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const sess = getAuthenticatedSession(req);
    if (!sess) {
      res.status(401).json({
        ok: false,
        errorCode: 'SESSION_EXPIRED',
        message: 'Session သက်တမ်းကုန်ဆုံးသွားပါပြီ။ Access Code ဖြင့် ပြန်လည်ဝင်ရောက်ပါ။',
      });
      return;
    }

    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const moduleIndex = Number(body.moduleIndex);
    if (!Number.isInteger(moduleIndex) || moduleIndex < 0 || moduleIndex > 5) {
      res.status(400).json({ ok: false, message: 'Invalid moduleIndex.' });
      return;
    }

    if (sess.role === 'admin') {
      res.json({
        ok: true,
        allowed: true,
        role: 'admin',
        moduleIndex,
        retriesUsed: 0,
        maxRetries: null,
        remaining: null,
        moduleRetries: sess.moduleRetries,
      });
      return;
    }

    const key = String(moduleIndex);
    const used = Number(sess.moduleRetries[key] || 0);
    if (used >= MODULE_MAX_RETRIES) {
      res.status(403).json({
        ok: false,
        allowed: false,
        errorCode: 'MODULE_RETRY_EXHAUSTED',
        moduleIndex,
        retriesUsed: used,
        maxRetries: MODULE_MAX_RETRIES,
        remaining: 0,
        moduleRetries: sess.moduleRetries,
        message: `Module ${moduleIndex + 1} အတွက် ပြန်လည်စမ်းသပ်ခွင့် (၃) ကြိမ် ပြည့်သွားပြီ ဖြစ်ပါသည်။`,
      });
      return;
    }

    sess.moduleRetries[key] = used + 1;
    await persistStore(store);

    res.json({
      ok: true,
      allowed: true,
      role: 'buyer',
      moduleIndex,
      retriesUsed: sess.moduleRetries[key],
      maxRetries: MODULE_MAX_RETRIES,
      remaining: Math.max(0, MODULE_MAX_RETRIES - sess.moduleRetries[key]),
      moduleRetries: sess.moduleRetries,
    });
  });

  app.post('/api/access/complete', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const sess = getAuthenticatedSession(req);
    if (!sess) {
      res.status(401).json({ ok: false, errorCode: 'SESSION_EXPIRED' });
      return;
    }
    if (!sess.completed) {
      sess.completed = true;
      await persistStore(store);
    }
    res.json(formatSessionResponse(sess));
  });

  app.post('/api/access/start-new-run', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const sess = getAuthenticatedSession(req);
    if (!sess) {
      res.status(401).json({
        ok: false,
        errorCode: 'SESSION_EXPIRED',
        message: 'Session သက်တမ်းကုန်ဆုံးသွားပါပြီ။ Access Code ဖြင့် ပြန်လည်ဝင်ရောက်ပါ။',
      });
      return;
    }

    if (sess.role === 'admin') {
      sess.completed = false;
      sess.moduleRetries = defaultModuleRetries();
      sess.expiresAt = Date.now() + SESSION_TTL_MS;
      await persistStore(store);
      res.json(formatSessionResponse(sess));
      return;
    }

    if (sess.source === 'env' && sess.codeId) {
      const rec = store.envBuyerUsage[sess.codeId];
      if (!rec || rec.usesUsed >= rec.maxUses) {
        res.status(403).json({
          ok: false,
          errorCode: 'QUOTA_EXHAUSTED',
          usesUsed: rec ? rec.usesUsed : BUYER_MAX_USES,
          maxUses: rec ? rec.maxUses : BUYER_MAX_USES,
          remainingUses: 0,
          message: 'ဤ Access Code ၏ အသုံးပြုခွင့် (၂) ကြိမ်စလုံး ပြည့်သွားပြီ ဖြစ်ပါသဖြင့် စစ်ဆေးမှု အသစ်ပြန်စတင်ခွင့် မရှိတော့ပါ။ သင်၏ Page 1 နှင့် Page 2 PNG ရလဒ်များကို Download ဆွဲသိမ်းဆည်းထားပါ။',
        });
        return;
      }
      rec.usesUsed += 1;
      rec.updatedAt = new Date().toISOString();
    } else if (sess.source === 'store' && sess.codeId) {
      const rec = store.buyerCodes.find((b) => b.id === sess.codeId);
      if (!rec || !rec.active || rec.usesUsed >= rec.maxUses) {
        res.status(403).json({
          ok: false,
          errorCode: 'QUOTA_EXHAUSTED',
          usesUsed: rec ? rec.usesUsed : BUYER_MAX_USES,
          maxUses: rec ? rec.maxUses : BUYER_MAX_USES,
          remainingUses: 0,
          message: 'ဤ Access Code ၏ အသုံးပြုခွင့် (၂) ကြိမ်စလုံး ပြည့်သွားပြီ ဖြစ်ပါသဖြင့် စစ်ဆေးမှု အသစ်ပြန်စတင်ခွင့် မရှိတော့ပါ။ သင်၏ Page 1 နှင့် Page 2 PNG ရလဒ်များကို Download ဆွဲသိမ်းဆည်းထားပါ။',
        });
        return;
      }
      rec.usesUsed += 1;
      rec.updatedAt = new Date().toISOString();
    }

    sess.completed = false;
    sess.moduleRetries = defaultModuleRetries();
    sess.expiresAt = Date.now() + SESSION_TTL_MS;
    await persistStore(store);
    res.json(formatSessionResponse(sess));
  });

  app.post('/api/access/logout', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const cookies = parseCookies(req);
    const rawToken = cookies[SESSION_COOKIE_NAME];
    if (rawToken) {
      delete store.sessions[hashToken(rawToken)];
      await persistStore(store);
    }
    clearSessionCookie(res, req);
    res.json({ ok: true });
  });

  // Creator/Admin Code Management endpoints
  app.get('/api/access/admin/codes', (req: Request, res: Response) => {
    const sess = getAuthenticatedSession(req);
    if (!sess || sess.role !== 'admin') {
      res.status(403).json({ ok: false, message: 'Admin authorization required.' });
      return;
    }
    const storeList = store.buyerCodes.map((b) => ({
      id: b.id,
      labelMasked: b.labelMasked,
      usesUsed: b.usesUsed,
      maxUses: b.maxUses,
      active: b.active,
      source: 'store',
      updatedAt: b.updatedAt,
    }));
    const envList = getEnvBuyerCodes().map((raw) => {
      const id = computeEnvBuyerId(raw);
      const u = store.envBuyerUsage[id];
      return {
        id,
        labelMasked: maskCode(raw),
        usesUsed: u ? u.usesUsed : 0,
        maxUses: u ? u.maxUses : BUYER_MAX_USES,
        active: true,
        source: 'env',
        updatedAt: u ? u.updatedAt : null,
      };
    });
    res.json({ ok: true, codes: [...envList, ...storeList] });
  });

  app.post('/api/access/admin/codes', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const sess = getAuthenticatedSession(req);
    if (!sess || sess.role !== 'admin') {
      res.status(403).json({ ok: false, message: 'Admin authorization required.' });
      return;
    }
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const newCode = typeof body.code === 'string' ? body.code.trim() : '';
    if (newCode.length < 4 || newCode.length > 128) {
      res.status(400).json({ ok: false, message: 'Buyer Access Code သည် အနည်းဆုံး စာလုံး (၄) လုံး ရှိရပါမည်။' });
      return;
    }
    const envAdmin = getEnvAdminCode();
    if (envAdmin && timingSafeStringEqual(newCode, envAdmin)) {
      res.status(400).json({ ok: false, message: 'Creator/Admin Code နှင့် တူညီသော Buyer Code ထည့်၍ မရပါ။' });
      return;
    }
    const duplicateStore = store.buyerCodes.some((b) => verifySecretScrypt(newCode, b));
    const duplicateEnv = getEnvBuyerCodes().some((b) => timingSafeStringEqual(newCode, b));
    if (duplicateStore || duplicateEnv) {
      res.status(409).json({ ok: false, message: 'ဤ Buyer Code သည် စာရင်းထဲတွင် ရှိပြီးသား ဖြစ်ပါသည်။' });
      return;
    }

    const scrypt = hashSecretScrypt(newCode);
    const nowIso = new Date().toISOString();
    const rec: BuyerCodeRecord = {
      id: 'bc_' + crypto.randomBytes(8).toString('hex'),
      labelMasked: maskCode(newCode),
      salt: scrypt.salt,
      hash: scrypt.hash,
      usesUsed: 0,
      maxUses: BUYER_MAX_USES,
      active: true,
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    store.buyerCodes.push(rec);
    await persistStore(store);
    res.json({ ok: true, id: rec.id, labelMasked: rec.labelMasked });
  });

  app.post('/api/access/admin/reset-usage', verifyCsrfHeaderAndOrigin, async (req: Request, res: Response) => {
    const sess = getAuthenticatedSession(req);
    if (!sess || sess.role !== 'admin') {
      res.status(403).json({ ok: false, message: 'Admin authorization required.' });
      return;
    }
    const body = req.body && typeof req.body === 'object' ? (req.body as Record<string, unknown>) : {};
    const codeId = typeof body.codeId === 'string' ? body.codeId.trim() : '';
    if (!codeId) {
      res.status(400).json({ ok: false, message: 'Missing codeId.' });
      return;
    }
    const storeRec = store.buyerCodes.find((b) => b.id === codeId);
    if (storeRec) {
      storeRec.usesUsed = 0;
      storeRec.updatedAt = new Date().toISOString();
      await persistStore(store);
      res.json({ ok: true });
      return;
    }
    if (store.envBuyerUsage[codeId]) {
      store.envBuyerUsage[codeId].usesUsed = 0;
      store.envBuyerUsage[codeId].updatedAt = new Date().toISOString();
      await persistStore(store);
      res.json({ ok: true });
      return;
    }
    res.status(404).json({ ok: false, message: 'Code record not found.' });
  });

  // Frontend serving: Vite middleware in dev, dist/ in production
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`DASSY Assessment server running on port ${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
