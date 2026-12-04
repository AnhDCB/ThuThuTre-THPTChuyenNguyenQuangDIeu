import express, { Request, Response, NextFunction } from 'express';
import http from 'http';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';

const IS_VERCEL = Boolean(process.env.VERCEL);
const ROOT_DIR =
  typeof import.meta?.url === 'string'
    ? path.dirname(fileURLToPath(import.meta.url))
    : process.cwd();

// Data paths (use /tmp on Vercel serverless where deployment bundle is read-only)
const BUNDLED_DB_FILE = path.resolve(ROOT_DIR, 'data', 'db.json');
const DATA_DIR = IS_VERCEL ? '/tmp/thuthutre-data' : path.resolve(ROOT_DIR, 'data');
const DB_FILE = path.resolve(DATA_DIR, 'db.json');
const UPLOADS_DIR = IS_VERCEL
  ? '/tmp/thuthutre-uploads'
  : path.resolve(ROOT_DIR, 'public', 'uploads');

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}
if (IS_VERCEL && !fs.existsSync(DB_FILE) && fs.existsSync(BUNDLED_DB_FILE)) {
  try {
    fs.copyFileSync(BUNDLED_DB_FILE, DB_FILE);
  } catch (err) {
    console.warn('Could not seed db.json to /tmp:', err);
  }
}
if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

// Interfaces for DB
interface StoredUser {
  id: string;
  username: string;
  email?: string;
  role: 'ADMIN' | 'BOSS';
  status: 'ACTIVE' | 'LOCKED' | 'REVOKED';
  salt: string;
  passwordHash: string;
  createdAt: string;
  lastLogin: string | null;
  mustChangePassword?: boolean;
}

interface StoredSession {
  token: string;
  userId: string;
  username: string;
  role: 'ADMIN' | 'BOSS';
  activeRole: 'ADMIN' | 'BOSS';
  createdAt: number;
  expiresAt: number;
}

interface DatabaseSchema {
  users: StoredUser[];
  categories: any[];
  posts: any[];
  comments: any[];
  auditLogs: any[];
  blockedViewers: any[];
  siteSettings: any;
  notifications?: any[];
}

// Password hashing helper using standard PBKDF2
function hashPassword(password: string, salt: string): string {
  return crypto.pbkdf2Sync(password, salt, 100000, 64, 'sha512').toString('hex');
}

function verifyPassword(password: string, salt: string, expectedHash: string): boolean {
  const hash = hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(hash, 'hex'), Buffer.from(expectedHash, 'hex'));
}

// In-memory active sessions
const sessions: Map<string, StoredSession> = new Map();

// Rate limiting & spam storage
const commentRateLimits: Map<string, number> = new Map();

// Initial database seeding
function getInitialData(): DatabaseSchema {
  const bossSalt = crypto.randomBytes(16).toString('hex');
  const bossHash = hashPassword('@nh_DCB', bossSalt);

  const initialBoss: StoredUser = {
    id: 'user_boss_anh_dcb',
    username: 'Anh_DCB',
    email: 'admin@thuvientruonghoc.edu.vn',
    role: 'BOSS',
    status: 'ACTIVE',
    salt: bossSalt,
    passwordHash: bossHash,
    createdAt: new Date().toISOString(),
    lastLogin: null,
    mustChangePassword: false,
  };

  const initialCategories = [
    {
      id: 'cat_gioi_thieu_sach',
      name: 'I. Tổng quan về thư viện',
      slug: 'tong-quan-ve-thu-vien',
      description: 'Tổng quan không gian, lịch sử, nội quy và hoạt động chung của thư viện trường.',
      icon: 'Library',
      order: 1,
      isVisible: true,
    },
    {
      id: 'cat_radio',
      name: 'II. Radio',
      slug: 'radio',
      description: '',
      icon: 'Video',
      order: 2,
      isVisible: true,
    },
    {
      id: 'cat_hoat_dong_chu_diem',
      name: 'III. Hoạt động theo chủ điểm',
      slug: 'hoat-dong-theo-chu-diem',
      description: '',
      icon: 'Calendar',
      order: 3,
      isVisible: true,
    },
    {
      id: 'cat_loi_hay_y_dep',
      name: 'IV. Lời hay ý đẹp',
      slug: 'loi-hay-y-dep',
      description: '',
      icon: 'BookmarkCheck',
      order: 4,
      isVisible: true,
    },
    {
      id: 'cat_ban_yeu_sach',
      name: 'V. Chuyên mục: Bạn yêu sách',
      slug: 'ban-yeu-sach',
      description: '',
      icon: 'Heart',
      order: 5,
      isVisible: true,
    },
    {
      id: 'cat_lich_su_dia_phuong',
      name: 'VI. Lịch sử địa phương',
      slug: 'lich-su-dia-phuong',
      description: '',
      icon: 'FileText',
      order: 6,
      isVisible: true,
    },
  ];

  // Completely clean initial states: populated only as real actions happen
  const initialPosts: any[] = [];
  const initialComments: any[] = [];
  const initialAuditLogs: any[] = [];

  const initialSettings = {
    libraryName: 'THỦ THƯ TRẺ',
    schoolName: 'Trường THPT Chuyên Nguyễn Quang Diêu',
    subtitle: 'Nơi chúng ta gặp nhau, chia sẻ cho nhau những điều tốt đẹp và ý nghĩa nhất',
    heroBannerUrl: '', // Empty initially with (+) for Admin/Boss to insert
    logoUrl: '',
    themePrimaryColor: '#2563eb', // Royal blue
    contactAddress: '', // Empty initially with (+) for Admin/Boss to add
    contactPhone: '',
    contactEmail: '',
    openingHours: '',
    footerQuote: 'Sách là ngọn đèn bất diệt soi sáng trí tuệ nhân loại.',
    copyrightText: '© 2026 CLB Thủ Thư Trẻ - Trường THPT Chuyên Nguyễn Quang Diêu. Bản quyền thuộc về Nhà Trường.',
    highlight1: 'Tài liệu, sách chọn lọc',
    highlight2: 'Nơi trao dồi kiến thức tâm hồn',
    highlight3: 'Thư viện trẻ đầy nhiệt huyết',
    maxUploadSizeMB: 25,
    commentRateLimitSeconds: 20,
    spamKeywords: ['casino', 'cờ bạc', 'lừa đảo', 'hack', 'vay tiền', 'tục tĩu', 'chửi thề'],
    siteBackgroundUrl: '',
    siteBackgroundOpacity: 0.15,
    siteBackgroundMode: 'cover',
  };

  return {
    users: [initialBoss],
    categories: initialCategories,
    posts: initialPosts,
    comments: initialComments,
    auditLogs: initialAuditLogs,
    blockedViewers: [],
    siteSettings: initialSettings,
    notifications: [],
  };
}

// Load DB from file or create new
function loadDatabase(): DatabaseSchema {
  try {
    if (fs.existsSync(DB_FILE)) {
      const raw = fs.readFileSync(DB_FILE, 'utf-8');
      const data = JSON.parse(raw);
      // Ensure all fields exist
      if (!data.users || data.users.length === 0) {
        return saveDatabase(getInitialData());
      }
      data.users.forEach((u: StoredUser) => {
        if (u.role === 'BOSS') {
          u.mustChangePassword = false;
        }
      });
      if (!data.notifications) {
        data.notifications = [];
      }
      return data;
    }
  } catch (err) {
    console.error('Error loading db.json, creating initial data:', err);
  }
  const initial = getInitialData();
  saveDatabase(initial);
  return initial;
}

let db = loadDatabase();

function saveDatabase(data: DatabaseSchema): DatabaseSchema {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(data, null, 2), 'utf-8');
    db = data;
  } catch (err) {
    console.error('Error saving db.json:', err);
  }
  return db;
}

// Helper to log audit trail
function recordAuditLog(
  account: string,
  role: string,
  action: string,
  target: string,
  result: 'SUCCESS' | 'FAILURE',
  details?: string,
  ip?: string
) {
  const log = {
    id: 'log_' + Date.now() + '_' + Math.random().toString(36).substring(2, 7),
    account,
    role,
    action,
    target,
    timestamp: new Date().toISOString(),
    result,
    details: details || '',
    ip: ip || '127.0.0.1',
  };
  db.auditLogs.unshift(log);
  if (db.auditLogs.length > 2000) {
    db.auditLogs = db.auditLogs.slice(0, 2000);
  }
  saveDatabase(db);
}

// Token helper
function createSession(user: StoredUser, activeRole: 'ADMIN' | 'BOSS'): string {
  const token = 'tok_' + crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  const session: StoredSession = {
    token,
    userId: user.id,
    username: user.username,
    role: user.role,
    activeRole,
    createdAt: now,
    expiresAt: now + 7 * 24 * 60 * 60 * 1000, // 7 days
  };
  sessions.set(token, session);
  return token;
}

function getSession(req: Request): StoredSession | null {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return null;
  }
  const token = authHeader.substring(7).trim();
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt < Date.now()) {
    sessions.delete(token);
    return null;
  }
  // Verify user still active in DB
  const user = db.users.find(u => u.id === session.userId);
  if (!user || user.status !== 'ACTIVE') {
    sessions.delete(token);
    return null;
  }
  return session;
}

// Sanitized user object without credentials
function sanitizeUser(user: StoredUser) {
  return {
    id: user.id,
    username: user.username,
    email: user.email,
    role: user.role,
    status: user.status,
    createdAt: user.createdAt,
    lastLogin: user.lastLogin,
    mustChangePassword: user.role === 'BOSS' ? false : !!user.mustChangePassword,
  };
}

// Express app setup
export function createExpressApp() {
  const app = express();

  // Body parser with 50MB limit to handle documents and images
  app.use(express.json({ limit: '50mb' }));
  app.use(express.urlencoded({ limit: '50mb', extended: true }));

  // Static uploads directory
  app.use('/uploads', express.static(UPLOADS_DIR));
  app.use('/api/uploads', express.static(UPLOADS_DIR));

  // Request IP helper
  const getClientIp = (req: Request): string => {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string') return forwarded.split(',')[0].trim();
    return req.socket.remoteAddress || '127.0.0.1';
  };

  // ==========================================
  // AUTHENTICATION ROUTES (TWO INDEPENDENT PORTALS)
  // ==========================================

  /**
   * PORTAL 1: ĐĂNG NHẬP ADMIN
   * - If credentials match an Admin account: grants ADMIN session.
   * - If credentials match Boss (Anh_DCB): grants an ADMIN session ONLY! Boss dashboard is strictly hidden.
   */
  app.post('/api/auth/login-admin', (req: Request, res: Response) => {
    const { username, password } = req.body;
    const ip = getClientIp(req);

    if (!username || !password) {
      return res.status(400).json({ error: 'Vui lòng cung cấp đầy đủ tên đăng nhập và mật khẩu.' });
    }

    const user = db.users.find(u => u.username.toLowerCase() === String(username).toLowerCase().trim());
    if (!user) {
      recordAuditLog(username, 'UNKNOWN', 'ADMIN_LOGIN', 'Cổng Đăng nhập Admin', 'FAILURE', 'Tên đăng nhập không tồn tại', ip);
      return res.status(401).json({ error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
    }

    if (user.status === 'LOCKED') {
      recordAuditLog(user.username, user.role, 'ADMIN_LOGIN', 'Cổng Đăng nhập Admin', 'FAILURE', 'Tài khoản đã bị khóa', ip);
      return res.status(403).json({ error: 'Tài khoản này đã bị tạm khóa bởi Ban Giám Hiệu/Boss.' });
    }

    if (user.status === 'REVOKED') {
      recordAuditLog(user.username, user.role, 'ADMIN_LOGIN', 'Cổng Đăng nhập Admin', 'FAILURE', 'Quyền Admin đã bị thu hồi', ip);
      return res.status(403).json({ error: 'Quyền Quản trị viên của tài khoản này đã bị thu hồi.' });
    }

    const isValid = verifyPassword(password, user.salt, user.passwordHash);
    if (!isValid) {
      recordAuditLog(user.username, user.role, 'ADMIN_LOGIN', 'Cổng Đăng nhập Admin', 'FAILURE', 'Mật khẩu không đúng', ip);
      return res.status(401).json({ error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
    }

    // Success! If Boss logs in here, issue token with activeRole 'ADMIN'
    user.lastLogin = new Date().toISOString();
    saveDatabase(db);

    const token = createSession(user, 'ADMIN');
    recordAuditLog(
      user.username,
      'ADMIN',
      'ADMIN_LOGIN',
      'Cổng Đăng nhập Admin',
      'SUCCESS',
      user.role === 'BOSS' ? 'Boss đăng nhập qua cổng Admin (chỉ cấp quyền Admin)' : 'Đăng nhập Admin thành công',
      ip
    );

    return res.json({
      token,
      user: sanitizeUser(user),
      activeRole: 'ADMIN',
      message: 'Đăng nhập Quản trị viên thành công.',
    });
  });

  /**
   * PORTAL 2: ĐĂNG NHẬP BOSS
   * - Only accounts with role 'BOSS' can log in here.
   * - If an Admin attempts to log in here, return EXACT message:
   *   "Không đủ thẩm quyền để truy cập khu vực này!"
   */
  app.post('/api/auth/login-boss', (req: Request, res: Response) => {
    const { username, password } = req.body;
    const ip = getClientIp(req);

    if (!username || !password) {
      return res.status(400).json({ error: 'Vui lòng cung cấp đầy đủ tên đăng nhập và mật khẩu.' });
    }

    const user = db.users.find(u => u.username.toLowerCase() === String(username).toLowerCase().trim());

    // If user is Admin trying to login via Boss portal:
    if (user && user.role === 'ADMIN') {
      recordAuditLog(user.username, 'ADMIN', 'BOSS_PORTAL_ACCESS_DENIED', 'Cổng Đăng nhập Boss', 'FAILURE', 'Admin cố đăng nhập cổng Boss', ip);
      return res.status(403).json({ error: 'Không đủ thẩm quyền để truy cập khu vực này!' });
    }

    if (!user || user.role !== 'BOSS') {
      recordAuditLog(username, 'UNKNOWN', 'BOSS_LOGIN', 'Cổng Đăng nhập Boss', 'FAILURE', 'Tài khoản Boss không tồn tại', ip);
      return res.status(401).json({ error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
    }

    if (user.status !== 'ACTIVE') {
      return res.status(403).json({ error: 'Tài khoản Boss đang không ở trạng thái hoạt động.' });
    }

    const isValid = verifyPassword(password, user.salt, user.passwordHash);
    if (!isValid) {
      recordAuditLog(user.username, 'BOSS', 'BOSS_LOGIN', 'Cổng Đăng nhập Boss', 'FAILURE', 'Sai mật khẩu Boss', ip);
      return res.status(401).json({ error: 'Tên đăng nhập hoặc mật khẩu không chính xác.' });
    }

    user.lastLogin = new Date().toISOString();
    saveDatabase(db);

    const token = createSession(user, 'BOSS');
    recordAuditLog(user.username, 'BOSS', 'BOSS_LOGIN', 'Cổng Quản trị Boss', 'SUCCESS', 'Đăng nhập cổng Boss thành công với toàn quyền', ip);

    return res.json({
      token,
      user: sanitizeUser(user),
      activeRole: 'BOSS',
      message: 'Đăng nhập Chủ sở hữu (Boss) thành công.',
    });
  });

  // Current session info
  app.get('/api/auth/me', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session) {
      return res.json({ user: null, activeRole: 'VIEWER' });
    }
    const user = db.users.find(u => u.id === session.userId);
    if (!user) {
      return res.json({ user: null, activeRole: 'VIEWER' });
    }
    return res.json({
      user: sanitizeUser(user),
      activeRole: session.activeRole,
    });
  });

  // Logout
  app.post('/api/auth/logout', (req: Request, res: Response) => {
    const authHeader = req.headers.authorization;
    if (authHeader && authHeader.startsWith('Bearer ')) {
      const token = authHeader.substring(7).trim();
      const session = sessions.get(token);
      if (session) {
        recordAuditLog(session.username, session.activeRole, 'LOGOUT', 'Hệ thống', 'SUCCESS', 'Đăng xuất khỏi hệ thống', getClientIp(req));
        sessions.delete(token);
      }
    }
    return res.json({ success: true, message: 'Đăng xuất thành công.' });
  });

  // Change password for current user
  app.post('/api/auth/change-password', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session) return res.status(401).json({ error: 'Yêu cầu đăng nhập.' });

    const { oldPassword, newPassword } = req.body;
    if (!oldPassword || !newPassword) {
      return res.status(400).json({ error: 'Vui lòng cung cấp mật khẩu hiện tại và mật khẩu mới.' });
    }
    if (newPassword.length < 6) {
      return res.status(400).json({ error: 'Mật khẩu mới phải có ít nhất 6 ký tự.' });
    }

    const user = db.users.find(u => u.id === session.userId);
    if (!user) return res.status(404).json({ error: 'Không tìm thấy tài khoản.' });

    const isMatch = verifyPassword(oldPassword, user.salt, user.passwordHash);
    if (!isMatch) {
      return res.status(400).json({ error: 'Mật khẩu hiện tại không đúng.' });
    }

    user.salt = crypto.randomBytes(16).toString('hex');
    user.passwordHash = hashPassword(newPassword, user.salt);
    user.mustChangePassword = false;
    saveDatabase(db);

    recordAuditLog(user.username, session.activeRole, 'CHANGE_PASSWORD', 'Tài khoản cá nhân', 'SUCCESS', 'Đổi mật khẩu thành công', getClientIp(req));
    return res.json({ success: true, message: 'Đổi mật khẩu thành công.' });
  });

  // ==========================================
  // BOSS: QUẢN LÝ TÀI KHOẢN ADMIN
  // ==========================================

  // List all Admin accounts (Boss only)
  app.get('/api/boss/admins', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền truy cập trang quản lý Admin.' });
    }

    const admins = db.users
      .filter(u => u.role === 'ADMIN')
      .map(sanitizeUser);

    return res.json(admins);
  });

  // Add new Admin account (Boss only)
  app.post('/api/boss/admins', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền thêm Admin.' });
    }

    const { username, email, password, status } = req.body;
    if (!username || !password) {
      return res.status(400).json({ error: 'Tên đăng nhập và mật khẩu là bắt buộc.' });
    }
    if (password.length < 6) {
      return res.status(400).json({ error: 'Mật khẩu Admin phải có ít nhất 6 ký tự.' });
    }

    const cleanUsername = String(username).trim();
    const existing = db.users.find(u => u.username.toLowerCase() === cleanUsername.toLowerCase());
    if (existing) {
      return res.status(400).json({ error: 'Tên đăng nhập này đã tồn tại trong hệ thống.' });
    }

    const salt = crypto.randomBytes(16).toString('hex');
    const passwordHash = hashPassword(password, salt);

    const newAdmin: StoredUser = {
      id: 'admin_' + Date.now() + '_' + Math.random().toString(36).substring(2, 6),
      username: cleanUsername,
      email: email ? String(email).trim() : '',
      role: 'ADMIN',
      status: status === 'LOCKED' ? 'LOCKED' : 'ACTIVE',
      salt,
      passwordHash,
      createdAt: new Date().toISOString(),
      lastLogin: null,
      mustChangePassword: false,
    };

    db.users.push(newAdmin);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'CREATE_ADMIN',
      `Tài khoản: ${cleanUsername}`,
      'SUCCESS',
      `Cấp quyền Quản trị viên mới cho ${cleanUsername}`,
      getClientIp(req)
    );

    return res.json({
      success: true,
      user: sanitizeUser(newAdmin),
      message: `Đã tạo tài khoản Admin ${cleanUsername} thành công.`,
    });
  });

  // Change Admin password (Boss only)
  app.put('/api/boss/admins/:id/password', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền đổi mật khẩu Admin.' });
    }

    const { newPassword } = req.body;
    if (!newPassword || newPassword.length < 6) {
      return res.status(400).json({ error: 'Mật khẩu mới phải có ít nhất 6 ký tự.' });
    }

    const targetUser = db.users.find(u => u.id === req.params.id && u.role === 'ADMIN');
    if (!targetUser) {
      return res.status(404).json({ error: 'Không tìm thấy tài khoản Admin này.' });
    }

    targetUser.salt = crypto.randomBytes(16).toString('hex');
    targetUser.passwordHash = hashPassword(newPassword, targetUser.salt);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'CHANGE_ADMIN_PASSWORD',
      `Tài khoản: ${targetUser.username}`,
      'SUCCESS',
      `Đổi mật khẩu cho Admin ${targetUser.username}`,
      getClientIp(req)
    );

    return res.json({ success: true, message: `Đã đổi mật khẩu cho Admin ${targetUser.username} thành công.` });
  });

  // Lock or Unlock Admin account (Boss only)
  app.put('/api/boss/admins/:id/status', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền thay đổi trạng thái Admin.' });
    }

    const { status } = req.body;
    if (status !== 'ACTIVE' && status !== 'LOCKED') {
      return res.status(400).json({ error: 'Trạng thái không hợp lệ.' });
    }

    const targetUser = db.users.find(u => u.id === req.params.id && u.role === 'ADMIN');
    if (!targetUser) {
      return res.status(404).json({ error: 'Không tìm thấy tài khoản Admin này.' });
    }

    targetUser.status = status;
    saveDatabase(db);

    // If locked, immediately kill all active sessions for this user
    if (status === 'LOCKED') {
      for (const [token, s] of sessions.entries()) {
        if (s.userId === targetUser.id) {
          sessions.delete(token);
        }
      }
    }

    recordAuditLog(
      session.username,
      'BOSS',
      status === 'LOCKED' ? 'LOCK_ADMIN' : 'UNLOCK_ADMIN',
      `Tài khoản: ${targetUser.username}`,
      'SUCCESS',
      status === 'LOCKED' ? `Khóa tài khoản Admin ${targetUser.username}` : `Mở khóa tài khoản Admin ${targetUser.username}`,
      getClientIp(req)
    );

    return res.json({
      success: true,
      user: sanitizeUser(targetUser),
      message: `Đã ${status === 'LOCKED' ? 'khóa' : 'mở khóa'} tài khoản Admin ${targetUser.username}.`,
    });
  });

  // Revoke Admin permissions (Boss only)
  app.delete('/api/boss/admins/:id', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền thu hồi quyền Admin.' });
    }

    const targetIndex = db.users.findIndex(u => u.id === req.params.id && u.role === 'ADMIN');
    if (targetIndex === -1) {
      return res.status(404).json({ error: 'Không tìm thấy tài khoản Admin này.' });
    }

    const targetUser = db.users[targetIndex];
    targetUser.status = 'REVOKED';

    // Invalidate any active sessions immediately
    for (const [token, s] of sessions.entries()) {
      if (s.userId === targetUser.id) {
        sessions.delete(token);
      }
    }

    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'REVOKE_ADMIN',
      `Tài khoản: ${targetUser.username}`,
      'SUCCESS',
      `Thu hồi vĩnh viễn quyền Admin của ${targetUser.username}`,
      getClientIp(req)
    );

    return res.json({
      success: true,
      message: `Đã thu hồi quyền Admin của tài khoản ${targetUser.username}. Tài khoản lập tức bị vô hiệu hóa.`,
    });
  });

  // ==========================================
  // CATEGORIES ROUTES
  // ==========================================

  // Get categories with dynamic post count
  app.get('/api/categories', (req: Request, res: Response) => {
    const session = getSession(req);
    const isElevated = session && (session.activeRole === 'BOSS' || session.activeRole === 'ADMIN');

    const result = db.categories
      .filter(c => isElevated || c.isVisible !== false)
      .sort((a, b) => a.order - b.order)
      .map(c => {
        const count = db.posts.filter(p => p.categoryId === c.id && (isElevated || p.status === 'PUBLISHED')).length;
        return { ...c, postCount: count };
      });

    return res.json(result);
  });

  // Update categories (Boss only: rename, reorder, hide/show, desc)
  app.put('/api/categories', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền tùy chỉnh 6 danh mục chính.' });
    }

    const { categories } = req.body;
    if (!Array.isArray(categories)) {
      return res.status(400).json({ error: 'Dữ liệu danh mục không hợp lệ.' });
    }

    db.categories = categories;
    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'UPDATE_CATEGORIES',
      '6 Danh mục Thư viện',
      'SUCCESS',
      'Cập nhật thứ tự, tên gọi và trạng thái hiển thị danh mục',
      getClientIp(req)
    );

    return res.json({ success: true, categories: db.categories, message: 'Đã cập nhật danh mục thành công.' });
  });

  // ==========================================
  // POSTS ROUTES
  // ==========================================

  // Get posts with filtering
  app.get('/api/posts', (req: Request, res: Response) => {
    const session = getSession(req);
    const isElevated = session && (session.activeRole === 'BOSS' || session.activeRole === 'ADMIN');

    const { categoryId, search, authorId, status } = req.query;

    let posts = [...db.posts];

    // Filter by category
    if (categoryId && categoryId !== 'all') {
      posts = posts.filter(p => p.categoryId === categoryId);
    }

    // Filter by author
    if (authorId) {
      posts = posts.filter(p => p.authorId === authorId);
    }

    // Filter by status (Viewers can only see PUBLISHED)
    if (!isElevated) {
      posts = posts.filter(p => p.status === 'PUBLISHED');
    } else if (status) {
      posts = posts.filter(p => p.status === status);
    }

    // Filter by keyword search
    if (search && typeof search === 'string') {
      const q = search.toLowerCase();
      posts = posts.filter(
        p => p.title.toLowerCase().includes(q) ||
             (p.summary && p.summary.toLowerCase().includes(q)) ||
             (p.content && p.content.toLowerCase().includes(q))
      );
    }

    // Sort newest first
    posts.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

    // Enrich with category name
    const enriched = posts.map(p => {
      const cat = db.categories.find(c => c.id === p.categoryId);
      return {
        ...p,
        categoryName: cat ? cat.name : 'Chung',
      };
    });

    return res.json(enriched);
  });

  // Get single post by id
  app.get('/api/posts/:id', (req: Request, res: Response) => {
    const session = getSession(req);
    const isElevated = session && (session.activeRole === 'BOSS' || session.activeRole === 'ADMIN');

    const post = db.posts.find(p => p.id === req.params.id);
    if (!post) {
      return res.status(404).json({ error: 'Bài viết không tồn tại.' });
    }

    if (!isElevated && post.status !== 'PUBLISHED') {
      return res.status(403).json({ error: 'Bài viết này hiện chưa được công khai.' });
    }

    const cat = db.categories.find(c => c.id === post.categoryId);
    return res.json({
      ...post,
      categoryName: cat ? cat.name : 'Chung',
    });
  });

  // Create new post (Admin or Boss)
  app.post('/api/posts', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Bạn không có quyền đăng bài.' });
    }

    const {
      title,
      categoryId,
      summary,
      content,
      thumbnail,
      images,
      videoUrl,
      attachments,
      externalLinks,
      status,
    } = req.body;

    if (!title || !title.trim()) {
      return res.status(400).json({ error: 'Tiêu đề bài viết không được để trống.' });
    }
    if (!categoryId) {
      return res.status(400).json({ error: 'Vui lòng chọn danh mục cho bài viết.' });
    }
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Nội dung bài viết không được để trống.' });
    }

    const now = new Date().toISOString();
    const newPost = {
      id: 'post_' + Date.now() + '_' + Math.random().toString(36).substring(2, 6),
      title: title.trim(),
      categoryId,
      summary: summary ? summary.trim() : title.trim().substring(0, 160) + '...',
      content: content.trim(),
      thumbnail: thumbnail || 'https://images.unsplash.com/photo-1521587760476-6c12a4b040da?auto=format&fit=crop&w=1200&q=80',
      images: Array.isArray(images) ? images : [],
      videoUrl: videoUrl ? String(videoUrl).trim() : '',
      attachments: Array.isArray(attachments) ? attachments : [],
      externalLinks: Array.isArray(externalLinks) ? externalLinks : [],
      authorId: session.userId,
      authorName: session.activeRole === 'BOSS' ? `${session.username} (Chủ sở hữu)` : `${session.username} (Quản trị viên)`,
      status: status === 'DRAFT' ? 'DRAFT' : 'PUBLISHED',
      likesCount: 0,
      likedByVisitors: [],
      commentsCount: 0,
      createdAt: now,
      updatedAt: now,
    };

    db.posts.unshift(newPost);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      session.activeRole,
      'CREATE_POST',
      `Bài viết: "${newPost.title}"`,
      'SUCCESS',
      `Đăng bài viết mới vào danh mục ${categoryId} (${newPost.status})`,
      getClientIp(req)
    );

    return res.json({ success: true, post: newPost, message: 'Đăng bài viết thành công.' });
  });

  // Edit post (Admin can only edit own post; Boss can edit any)
  app.put('/api/posts/:id', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Bạn không có quyền chỉnh sửa bài viết.' });
    }

    const postIndex = db.posts.findIndex(p => p.id === req.params.id);
    if (postIndex === -1) {
      return res.status(404).json({ error: 'Không tìm thấy bài viết.' });
    }

    const post = db.posts[postIndex];

    // Admin rule: only own articles!
    if (session.activeRole === 'ADMIN' && post.authorId !== session.userId) {
      recordAuditLog(
        session.username,
        'ADMIN',
        'UNAUTHORIZED_EDIT_ATTEMPT',
        `Bài viết: "${post.title}"`,
        'FAILURE',
        'Admin cố chỉnh sửa bài viết của người khác',
        getClientIp(req)
      );
      return res.status(403).json({ error: 'Bạn chỉ có quyền chỉnh sửa bài viết do chính mình đăng tải!' });
    }

    const {
      title,
      categoryId,
      summary,
      content,
      thumbnail,
      images,
      videoUrl,
      attachments,
      externalLinks,
      status,
    } = req.body;

    if (title) post.title = title.trim();
    if (categoryId) post.categoryId = categoryId;
    if (summary !== undefined) post.summary = summary.trim();
    if (content) post.content = content.trim();
    if (thumbnail !== undefined) post.thumbnail = thumbnail;
    if (Array.isArray(images)) post.images = images;
    if (videoUrl !== undefined) post.videoUrl = String(videoUrl).trim();
    if (Array.isArray(attachments)) post.attachments = attachments;
    if (Array.isArray(externalLinks)) post.externalLinks = externalLinks;
    if (status) post.status = status;
    post.updatedAt = new Date().toISOString();

    saveDatabase(db);

    recordAuditLog(
      session.username,
      session.activeRole,
      'EDIT_POST',
      `Bài viết: "${post.title}"`,
      'SUCCESS',
      `Cập nhật nội dung bài viết`,
      getClientIp(req)
    );

    return res.json({ success: true, post, message: 'Cập nhật bài viết thành công.' });
  });

  // Delete post (Admin can only delete own post; Boss can delete any)
  app.delete('/api/posts/:id', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Bạn không có quyền xóa bài viết.' });
    }

    const post = db.posts.find(p => p.id === req.params.id);
    if (!post) {
      return res.status(404).json({ error: 'Không tìm thấy bài viết.' });
    }

    // Admin rule: only own articles!
    if (session.activeRole === 'ADMIN' && post.authorId !== session.userId) {
      recordAuditLog(
        session.username,
        'ADMIN',
        'UNAUTHORIZED_DELETE_ATTEMPT',
        `Bài viết: "${post.title}"`,
        'FAILURE',
        'Admin cố xóa bài viết của người khác',
        getClientIp(req)
      );
      return res.status(403).json({ error: 'Bạn chỉ có quyền xóa bài viết do chính mình tạo ra!' });
    }

    // Delete post and its comments
    db.posts = db.posts.filter(p => p.id !== req.params.id);
    db.comments = db.comments.filter(c => c.postId !== req.params.id);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      session.activeRole,
      'DELETE_POST',
      `Bài viết: "${post.title}"`,
      'SUCCESS',
      `Đã xóa vĩnh viễn bài viết cùng bình luận liên quan`,
      getClientIp(req)
    );

    return res.json({ success: true, message: `Đã xóa bài viết "${post.title}" thành công.` });
  });

  // Like or Unlike post (Viewer)
  app.post('/api/posts/:id/like', (req: Request, res: Response) => {
    const { visitorId } = req.body;
    const ip = getClientIp(req);

    if (!visitorId) {
      return res.status(400).json({ error: 'Thiếu định danh khách truy cập.' });
    }

    // Check if visitor is blocked
    const isBlocked = db.blockedViewers.some(b => b.visitorId === visitorId || b.ip === ip);
    if (isBlocked) {
      return res.status(403).json({ error: 'Bạn đã bị hạn chế tương tác trên hệ thống thư viện.' });
    }

    const post = db.posts.find(p => p.id === req.params.id);
    if (!post) {
      return res.status(404).json({ error: 'Không tìm thấy bài viết.' });
    }

    if (!Array.isArray(post.likedByVisitors)) {
      post.likedByVisitors = [];
    }

    const alreadyLikedIndex = post.likedByVisitors.indexOf(visitorId);
    let hasLiked = false;

    if (alreadyLikedIndex >= 0) {
      // Unlike
      post.likedByVisitors.splice(alreadyLikedIndex, 1);
      post.likesCount = Math.max(0, (post.likesCount || 1) - 1);
      hasLiked = false;
    } else {
      // Like
      post.likedByVisitors.push(visitorId);
      post.likesCount = (post.likesCount || 0) + 1;
      hasLiked = true;
    }

    saveDatabase(db);

    return res.json({
      success: true,
      hasLiked,
      likesCount: post.likesCount,
    });
  });

  // ==========================================
  // COMMENTS ROUTES
  // ==========================================

  // Get comments for a post
  app.get('/api/posts/:id/comments', (req: Request, res: Response) => {
    const comments = db.comments
      .filter(c => c.postId === req.params.id)
      .sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());

    return res.json(comments);
  });

  // Add comment with anti-spam and blocked visitor checks
  app.post('/api/posts/:id/comments', (req: Request, res: Response) => {
    const { authorName, content, visitorId } = req.body;
    const ip = getClientIp(req);

    if (!visitorId) {
      return res.status(400).json({ error: 'Thiếu định danh khách truy cập.' });
    }

    // 1. Check if blocked
    const isBlocked = db.blockedViewers.some(b => b.visitorId === visitorId || b.ip === ip);
    if (isBlocked) {
      return res.status(403).json({ error: 'Bạn đã bị Ban Quản Trị chặn gửi bình luận do vi phạm quy tắc.' });
    }

    // 2. Validate input
    if (!authorName || !authorName.trim()) {
      return res.status(400).json({ error: 'Vui lòng nhập tên hiển thị của bạn.' });
    }
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Nội dung bình luận không được để trống.' });
    }
    if (content.trim().length > 1000) {
      return res.status(400).json({ error: 'Bình luận không được vượt quá 1000 ký tự.' });
    }

    // 3. Anti-spam: Rate limit
    const rateLimitSeconds = db.siteSettings.commentRateLimitSeconds || 20;
    const lastCommentTime = commentRateLimits.get(visitorId) || 0;
    const now = Date.now();
    if (now - lastCommentTime < rateLimitSeconds * 1000) {
      const waitSec = Math.ceil((rateLimitSeconds * 1000 - (now - lastCommentTime)) / 1000);
      return res.status(429).json({ error: `Vui lòng đợi ${waitSec} giây trước khi gửi bình luận tiếp theo (Chống spam).` });
    }

    // 4. Anti-spam: Keyword filter
    const lowerContent = content.toLowerCase();
    const spamKeywords: string[] = db.siteSettings.spamKeywords || [];
    for (const kw of spamKeywords) {
      if (kw && lowerContent.includes(kw.toLowerCase())) {
        return res.status(400).json({ error: 'Nội dung bình luận chứa từ ngữ không phù hợp với môi trường học đường.' });
      }
    }

    const post = db.posts.find(p => p.id === req.params.id);
    if (!post) {
      return res.status(404).json({ error: 'Bài viết không tồn tại.' });
    }

    const newComment = {
      id: 'cmt_' + Date.now() + '_' + Math.random().toString(36).substring(2, 6),
      postId: post.id,
      authorName: authorName.trim(),
      content: content.trim(),
      visitorId,
      createdAt: new Date().toISOString(),
      ip,
    };

    db.comments.push(newComment);
    post.commentsCount = (post.commentsCount || 0) + 1;
    commentRateLimits.set(visitorId, now);
    saveDatabase(db);

    return res.json({ success: true, comment: newComment, message: 'Đã gửi bình luận thành công.' });
  });

  // Delete comment (Admin or Boss)
  app.delete('/api/posts/:postId/comments/:commentId', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Bạn không có quyền xóa bình luận.' });
    }

    const cmtIndex = db.comments.findIndex(c => c.id === req.params.commentId && c.postId === req.params.postId);
    if (cmtIndex === -1) {
      return res.status(404).json({ error: 'Không tìm thấy bình luận này.' });
    }

    const comment = db.comments[cmtIndex];
    db.comments.splice(cmtIndex, 1);

    const post = db.posts.find(p => p.id === req.params.postId);
    if (post) {
      post.commentsCount = Math.max(0, (post.commentsCount || 1) - 1);
    }
    saveDatabase(db);

    recordAuditLog(
      session.username,
      session.activeRole,
      'DELETE_COMMENT',
      `Bình luận của: ${comment.authorName}`,
      'SUCCESS',
      `Xóa bình luận vi phạm tại bài viết ${req.params.postId}`,
      getClientIp(req)
    );

    return res.json({ success: true, message: 'Đã xóa bình luận vi phạm.' });
  });

  // ==========================================
  // FILE UPLOADS
  // ==========================================

  // Upload endpoint (images, docs, pdfs, video)
  app.post('/api/uploads', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Chỉ Quản trị viên hoặc Boss mới có quyền tải tệp lên.' });
    }

    const { fileName, fileData, fileType } = req.body;
    if (!fileName || !fileData) {
      return res.status(400).json({ error: 'Dữ liệu tệp tải lên không hợp lệ.' });
    }

    const maxMB = db.siteSettings.maxUploadSizeMB || 25;
    // Approx size check for base64
    const approxBytes = (fileData.length * 3) / 4;
    if (approxBytes > maxMB * 1024 * 1024) {
      return res.status(400).json({ error: `Tệp tải lên vượt quá dung lượng cho phép (${maxMB} MB).` });
    }

    // Determine extension
    const ext = path.extname(fileName).toLowerCase();
    const allowedExts = ['.jpg', '.jpeg', '.png', '.webp', '.gif', '.pdf', '.doc', '.docx', '.mp4', '.webm'];
    if (ext && !allowedExts.includes(ext)) {
      return res.status(400).json({ error: 'Định dạng tệp không được hỗ trợ. Vui lòng tải lên ảnh, PDF, Word hoặc video.' });
    }

    // Save to disk if base64 data
    let publicUrl = '';
    const safeName = Date.now() + '_' + fileName.replace(/[^a-zA-Z0-9._-]/g, '_');
    const targetPath = path.resolve(UPLOADS_DIR, safeName);

    try {
      let base64Content = fileData;
      if (fileData.includes(';base64,')) {
        base64Content = fileData.split(';base64,')[1];
      }
      fs.writeFileSync(targetPath, Buffer.from(base64Content, 'base64'));
      publicUrl = `/uploads/${safeName}`;
    } catch (err) {
      console.error('File write error:', err);
      // Fallback to data URI if disk write fails
      publicUrl = fileData;
    }

    const formattedSize = approxBytes > 1024 * 1024
      ? (approxBytes / (1024 * 1024)).toFixed(1) + ' MB'
      : (approxBytes / 1024).toFixed(0) + ' KB';

    let categoryType: 'image' | 'pdf' | 'doc' | 'video' | 'other' = 'other';
    if (['.jpg', '.jpeg', '.png', '.webp', '.gif'].includes(ext)) categoryType = 'image';
    else if (ext === '.pdf') categoryType = 'pdf';
    else if (['.doc', '.docx'].includes(ext)) categoryType = 'doc';
    else if (['.mp4', '.webm'].includes(ext)) categoryType = 'video';

    recordAuditLog(
      session.username,
      session.activeRole,
      'UPLOAD_FILE',
      `Tệp: ${fileName}`,
      'SUCCESS',
      `Tải lên tệp dung lượng ${formattedSize}`,
      getClientIp(req)
    );

    return res.json({
      success: true,
      url: publicUrl,
      fileName,
      sizeFormatted: formattedSize,
      fileType: categoryType,
      message: 'Tải tệp lên thành công.',
    });
  });

  // ==========================================
  // BOSS DASHBOARD, AUDIT LOGS & SETTINGS
  // ==========================================

  // Overview stats (Boss only)
  app.get('/api/boss/stats', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền xem tổng quan hệ thống.' });
    }

    const totalPosts = db.posts.length;
    const publishedPosts = db.posts.filter(p => p.status === 'PUBLISHED').length;
    const draftPosts = db.posts.filter(p => p.status === 'DRAFT').length;

    const admins = db.users.filter(u => u.role === 'ADMIN');
    const totalAdmins = admins.length;
    const activeAdmins = admins.filter(u => u.status === 'ACTIVE').length;

    let totalLikes = 0;
    for (const p of db.posts) {
      totalLikes += (p.likesCount || 0);
    }
    const totalComments = db.comments.length;

    let totalFiles = 0;
    for (const p of db.posts) {
      if (p.attachments) totalFiles += p.attachments.length;
      if (p.images) totalFiles += p.images.length;
    }

    const categoriesStats = db.categories.map(c => ({
      categoryId: c.id,
      name: c.name,
      postCount: db.posts.filter(p => p.categoryId === c.id).length,
    }));

    const recentActivity = db.auditLogs.slice(0, 15);

    return res.json({
      totalPosts,
      publishedPosts,
      draftPosts,
      totalAdmins,
      activeAdmins,
      totalLikes,
      totalComments,
      totalFiles,
      categoriesStats,
      recentActivity,
    });
  });

  // Audit logs query (Boss only, server-logged, cannot be tampered)
  app.get('/api/boss/audit-logs', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền truy cập nhật ký hoạt động.' });
    }

    const { account, action, dateFrom, dateTo } = req.query;
    let logs = [...db.auditLogs];

    if (account && typeof account === 'string') {
      const q = account.toLowerCase();
      logs = logs.filter(l => l.account.toLowerCase().includes(q));
    }
    if (action && typeof action === 'string' && action !== 'ALL') {
      logs = logs.filter(l => l.action === action);
    }
    if (dateFrom && typeof dateFrom === 'string') {
      logs = logs.filter(l => new Date(l.timestamp) >= new Date(dateFrom));
    }
    if (dateTo && typeof dateTo === 'string') {
      const toDate = new Date(dateTo);
      toDate.setHours(23, 59, 59, 999);
      logs = logs.filter(l => new Date(l.timestamp) <= toDate);
    }

    return res.json(logs);
  });

  // Blocked Viewers Management (Boss only)
  app.get('/api/boss/blocked-viewers', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền quản lý người xem bị chặn.' });
    }
    return res.json(db.blockedViewers);
  });

  // Block a viewer
  app.post('/api/boss/blocked-viewers', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền chặn người dùng.' });
    }

    const { visitorId, ip, reason } = req.body;
    if (!visitorId && !ip) {
      return res.status(400).json({ error: 'Cần có định danh hoặc IP của người dùng để chặn.' });
    }

    const newBlocked = {
      id: 'blk_' + Date.now(),
      visitorId: visitorId || 'ip_' + ip,
      ip: ip || '',
      reason: reason ? String(reason).trim() : 'Vi phạm quy định bình luận/spam',
      blockedAt: new Date().toISOString(),
      blockedBy: session.username,
    };

    db.blockedViewers.push(newBlocked);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'BLOCK_VIEWER',
      `Định danh: ${newBlocked.visitorId}`,
      'SUCCESS',
      `Chặn Viewer với lý do: ${newBlocked.reason}`,
      getClientIp(req)
    );

    return res.json({ success: true, blocked: newBlocked, message: 'Đã chặn người xem thành công.' });
  });

  // Unblock a viewer
  app.delete('/api/boss/blocked-viewers/:id', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền gỡ chặn người dùng.' });
    }

    const index = db.blockedViewers.findIndex(b => b.id === req.params.id);
    if (index === -1) {
      return res.status(404).json({ error: 'Không tìm thấy người xem trong danh sách chặn.' });
    }

    const removed = db.blockedViewers[index];
    db.blockedViewers.splice(index, 1);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'UNBLOCK_VIEWER',
      `Định danh: ${removed.visitorId}`,
      'SUCCESS',
      'Gỡ bỏ trạng thái chặn người xem',
      getClientIp(req)
    );

    return res.json({ success: true, message: 'Đã gỡ chặn thành công.' });
  });

  // Public site settings
  app.get('/api/settings', (req: Request, res: Response) => {
    return res.json(db.siteSettings);
  });

  // Update site settings (Boss only: theme, banner, name, intro, footer, upload limits)
  app.put('/api/settings', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ Boss mới có quyền tùy chỉnh giao diện và cài đặt hệ thống.' });
    }

    const updates = req.body;
    db.siteSettings = {
      ...db.siteSettings,
      ...updates,
    };
    saveDatabase(db);

    recordAuditLog(
      session.username,
      'BOSS',
      'UPDATE_SETTINGS',
      'Cấu hình Website & Giao diện',
      'SUCCESS',
      'Thay đổi thông tin giao diện và cài đặt hệ thống',
      getClientIp(req)
    );

    return res.json({ success: true, settings: db.siteSettings, message: 'Cập nhật cấu hình website thành công.' });
  });

  // ==========================================
  // NOTIFICATIONS (30-DAY AUTO-EXPIRATION & BOSS HISTORY)
  // ==========================================
  const THIRTY_DAYS_MS = 30 * 24 * 60 * 60 * 1000;

  // 1. Public active notifications (available to all visitors, auto-expires after 30 days)
  app.get('/api/notifications', (req: Request, res: Response) => {
    const now = Date.now();
    const activeList = (db.notifications || []).filter((n: any) => {
      if (n.status === 'ARCHIVED') return false;
      const createdTime = new Date(n.createdAt).getTime();
      return now - createdTime < THIRTY_DAYS_MS;
    });

    // Pinned notifications first, then newest first
    activeList.sort((a: any, b: any) => {
      if (a.isPinned && !b.isPinned) return -1;
      if (!a.isPinned && b.isPinned) return 1;
      return new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime();
    });

    return res.json(activeList);
  });

  // 2. Boss-only Notification History (Full permanent archive of all notifications ever created)
  app.get('/api/notifications/history', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || session.activeRole !== 'BOSS') {
      return res.status(403).json({ error: 'Chỉ tài khoản Boss mới có quyền truy cập và kiểm tra toàn bộ lịch sử thông báo của hệ thống.' });
    }

    const now = Date.now();
    const historyList = [...(db.notifications || [])].map((n: any) => {
      const isExpired = now - new Date(n.createdAt).getTime() >= THIRTY_DAYS_MS;
      return {
        ...n,
        isExpired,
        displayStatus: n.status === 'ARCHIVED' ? 'ARCHIVED' : isExpired ? 'EXPIRED' : 'ACTIVE',
      };
    });

    historyList.sort((a: any, b: any) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
    return res.json(historyList);
  });

  // 3. Create Notification (Admin and Boss only)
  app.post('/api/notifications', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Chỉ Admin hoặc Boss mới có quyền tạo và đăng thông báo trên website.' });
    }

    const { title, content, type = 'INFO', isPinned = false } = req.body;
    if (!title || !title.trim()) {
      return res.status(400).json({ error: 'Vui lòng nhập tiêu đề thông báo.' });
    }
    if (!content || !content.trim()) {
      return res.status(400).json({ error: 'Vui lòng nhập nội dung thông báo.' });
    }

    const createdAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + THIRTY_DAYS_MS).toISOString();

    const newNotif = {
      id: `notif_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
      title: title.trim(),
      content: content.trim(),
      type: ['INFO', 'EVENT', 'NEW_BOOK', 'URGENT', 'SYSTEM'].includes(type) ? type : 'INFO',
      authorId: session.userId,
      authorName: session.username,
      authorRole: session.activeRole,
      createdAt,
      expiresAt,
      status: 'ACTIVE',
      isPinned: Boolean(isPinned),
    };

    if (!db.notifications) {
      db.notifications = [];
    }
    db.notifications.push(newNotif);
    saveDatabase(db);

    recordAuditLog(
      session.username,
      session.activeRole,
      'CREATE_NOTIFICATION',
      `Thông báo: ${newNotif.title}`,
      'SUCCESS',
      `Đăng thông báo mới (${newNotif.type}). Tự động hiển thị 30 ngày đến ${new Date(expiresAt).toLocaleDateString('vi-VN')}`,
      getClientIp(req)
    );

    return res.status(201).json({
      success: true,
      notification: newNotif,
      message: 'Đăng thông báo thành công! Thông báo sẽ tự động hiển thị trong 30 ngày trên web và lưu vĩnh viễn vào hệ thống lịch sử của Boss.',
    });
  });

  // 4. Archive/Remove Notification (Boss or Author Admin)
  app.delete('/api/notifications/:id', (req: Request, res: Response) => {
    const session = getSession(req);
    if (!session || (session.activeRole !== 'ADMIN' && session.activeRole !== 'BOSS')) {
      return res.status(403).json({ error: 'Bạn không có quyền thực hiện thao tác này.' });
    }

    const notif = (db.notifications || []).find((n: any) => n.id === req.params.id);
    if (!notif) {
      return res.status(404).json({ error: 'Thông báo không tồn tại.' });
    }

    if (session.activeRole === 'ADMIN' && notif.authorId !== session.userId) {
      return res.status(403).json({ error: 'Admin chỉ có quyền gỡ bỏ thông báo do chính mình tạo.' });
    }

    // Set to ARCHIVED so Boss permanently preserves historical record
    notif.status = 'ARCHIVED';
    notif.archivedAt = new Date().toISOString();
    notif.archivedBy = session.username;
    saveDatabase(db);

    recordAuditLog(
      session.username,
      session.activeRole,
      'ARCHIVE_NOTIFICATION',
      `Thông báo: ${notif.title}`,
      'SUCCESS',
      `Gỡ bỏ thông báo khỏi danh sách hiển thị và lưu vào kho lưu trữ`,
      getClientIp(req)
    );

    return res.json({ success: true, message: 'Đã gỡ bỏ thông báo khỏi web và lưu vào lịch sử của Boss.' });
  });

  return app;
}

const appInstance = IS_VERCEL ? createExpressApp() : null;
export default appInstance;

// ==========================================
// VITE DEV SERVER OR PRODUCTION STATIC SERVING
// ==========================================
async function startServer() {
  const app = createExpressApp();
  const portArgIndex = process.argv.indexOf('--port');
  const cliPort =
    portArgIndex !== -1 && process.argv[portArgIndex + 1]
      ? Number(process.argv[portArgIndex + 1])
      : null;
  const PORT = cliPort || 3000;
  const httpServer = http.createServer(app);

  if (process.env.NODE_ENV === 'production') {
    app.use(express.static(path.resolve(ROOT_DIR, 'dist')));
    app.get('*', (req: Request, res: Response) => {
      res.sendFile(path.resolve(ROOT_DIR, 'dist', 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: process.env.DISABLE_HMR === 'true' ? false : { server: httpServer },
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  const server = httpServer.listen(Number(PORT), '0.0.0.0', () => {
    console.log(`School Library Full-stack server running on http://0.0.0.0:${PORT}`);
  });

  server.on('error', (err: any) => {
    if (err.code === 'EADDRINUSE') {
      console.warn(`Port ${PORT} is temporarily busy. Retrying in 1s...`);
      setTimeout(() => {
        try {
          server.close();
        } catch {}
        server.listen(Number(PORT), '0.0.0.0');
      }, 1000);
    } else {
      console.error('Server listen error:', err);
    }
  });

  const handleShutdown = () => {
    try {
      server.close();
    } catch {}
    process.exit(0);
  };
  process.on('SIGTERM', handleShutdown);
  process.on('SIGINT', handleShutdown);
}

if (!IS_VERCEL) {
  startServer().catch(err => {
    console.error('Failed to start server:', err);
    process.exit(1);
  });
}
