"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.createApp = createApp;
const path_1 = __importDefault(require("path"));
const crypto_1 = __importDefault(require("crypto"));
const express_1 = __importDefault(require("express"));
const helmet_1 = __importDefault(require("helmet"));
const express_rate_limit_1 = __importDefault(require("express-rate-limit"));
const express_session_1 = __importDefault(require("express-session"));
const qrcode_1 = __importDefault(require("qrcode"));
const db_1 = require("./db");
const auth_1 = require("./auth");
const validation_1 = require("./validation");
const middleware_1 = require("./middleware");
const session_store_1 = require("./session-store");
function isProduction() {
    return process.env.NODE_ENV === 'production';
}
function createLimiter() {
    return (0, express_rate_limit_1.default)({
        windowMs: 15 * 60 * 1000,
        limit: 100,
        standardHeaders: 'draft-7',
        legacyHeaders: false,
    });
}
function regenerateSession(req) {
    return new Promise((resolve, reject) => {
        req.session.regenerate((error) => {
            if (error) {
                reject(error);
                return;
            }
            resolve();
        });
    });
}
function setAuthSession(req, userId) {
    req.session.userId = userId;
    req.session.csrfToken = crypto_1.default.randomBytes(32).toString('hex');
}
function clearPendingTwoFactor(req) {
    delete req.session.pendingTwoFactorUserId;
    delete req.session.twoFactorTempSecret;
}
function createApp() {
    const app = (0, express_1.default)();
    app.set('view engine', 'ejs');
    app.set('views', path_1.default.join(process.cwd(), 'views'));
    app.use(express_1.default.static(path_1.default.join(process.cwd(), 'public')));
    app.use((0, helmet_1.default)());
    app.use(createLimiter());
    app.use(express_1.default.urlencoded({ extended: false }));
    app.use((0, express_session_1.default)({
        name: 'secure_login_sid',
        secret: process.env.SESSION_SECRET ?? 'replace-me-in-production-with-a-long-random-secret',
        resave: false,
        saveUninitialized: false,
        rolling: true,
        cookie: {
            httpOnly: true,
            sameSite: 'lax',
            secure: isProduction(),
            maxAge: 1000 * 60 * 60 * 2,
        },
        store: new session_store_1.SQLiteSessionStore(),
    }));
    app.use(middleware_1.attachFlash);
    app.use(middleware_1.attachCsrfToken);
    app.use(middleware_1.verifyCsrf);
    app.use((req, res, next) => {
        res.locals.currentUserId = req.session.userId ?? null;
        next();
    });
    app.get('/', (req, res) => {
        const user = req.session.userId ? (0, db_1.getUserById)(req.session.userId) : undefined;
        res.render('home', {
            title: 'Secure Login App',
            user,
            flash: res.locals.flash,
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.get('/register', (req, res) => {
        res.render('register', {
            title: 'Register',
            flash: res.locals.flash,
            passwordPolicyHint: validation_1.passwordPolicyHint,
            values: { email: '' },
            errors: {},
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.post('/register', async (req, res) => {
        const parsed = validation_1.registrationSchema.safeParse({
            email: req.body.email,
            password: req.body.password,
        });
        if (!parsed.success) {
            res.status(400).render('register', {
                title: 'Register',
                flash: res.locals.flash,
                passwordPolicyHint: validation_1.passwordPolicyHint,
                values: { email: String(req.body.email ?? '') },
                errors: parsed.error.flatten().fieldErrors,
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        const email = (0, auth_1.normalizeEmail)(parsed.data.email);
        const existing = (0, db_1.getUserByEmail)(email);
        if (existing) {
            res.status(409).render('register', {
                title: 'Register',
                flash: res.locals.flash,
                passwordPolicyHint: validation_1.passwordPolicyHint,
                values: { email },
                errors: { email: ['An account with that email already exists.'] },
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        const passwordHash = await (0, auth_1.hashPassword)(parsed.data.password);
        (0, db_1.createUser)(email, passwordHash);
        await regenerateSession(req);
        req.session.csrfToken = crypto_1.default.randomBytes(32).toString('hex');
        (0, middleware_1.flash)(req, 'success', 'Account created. You can log in now.');
        res.redirect('/login');
    });
    app.get('/login', (req, res) => {
        res.render('login', {
            title: 'Login',
            flash: res.locals.flash,
            values: { email: '' },
            errors: {},
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.post('/login', async (req, res) => {
        const parsed = validation_1.loginSchema.safeParse({
            email: req.body.email,
            password: req.body.password,
        });
        if (!parsed.success) {
            res.status(400).render('login', {
                title: 'Login',
                flash: res.locals.flash,
                values: { email: String(req.body.email ?? '') },
                errors: parsed.error.flatten().fieldErrors,
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        const email = (0, auth_1.normalizeEmail)(parsed.data.email);
        const user = (0, db_1.getUserByEmail)(email);
        const passwordMatches = user ? await (0, auth_1.verifyPassword)(parsed.data.password, user.password_hash) : false;
        if (!user || !passwordMatches) {
            res.status(401).render('login', {
                title: 'Login',
                flash: res.locals.flash,
                values: { email },
                errors: { password: ['Invalid credentials.'] },
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        await regenerateSession(req);
        if (user.two_factor_enabled && user.two_factor_secret) {
            req.session.pendingTwoFactorUserId = user.id;
            req.session.twoFactorTempSecret = user.two_factor_secret;
            req.session.csrfToken = crypto_1.default.randomBytes(32).toString('hex');
            res.redirect('/two-factor');
            return;
        }
        setAuthSession(req, user.id);
        (0, middleware_1.flash)(req, 'success', 'Logged in successfully.');
        res.redirect('/dashboard');
    });
    app.get('/two-factor', (req, res) => {
        if (!req.session.pendingTwoFactorUserId || !req.session.twoFactorTempSecret) {
            (0, middleware_1.flash)(req, 'error', 'Please log in first.');
            res.redirect('/login');
            return;
        }
        res.render('two-factor-challenge', {
            title: 'Two-Factor Verification',
            flash: res.locals.flash,
            errors: {},
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.post('/two-factor', async (req, res) => {
        const parsed = validation_1.totpSchema.safeParse({ token: req.body.token });
        if (!req.session.pendingTwoFactorUserId || !req.session.twoFactorTempSecret) {
            (0, middleware_1.flash)(req, 'error', 'Please log in first.');
            res.redirect('/login');
            return;
        }
        if (!parsed.success) {
            res.status(400).render('two-factor-challenge', {
                title: 'Two-Factor Verification',
                flash: res.locals.flash,
                errors: parsed.error.flatten().fieldErrors,
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        const validToken = (0, auth_1.verifyTwoFactorToken)(parsed.data.token, req.session.twoFactorTempSecret);
        if (!validToken) {
            res.status(401).render('two-factor-challenge', {
                title: 'Two-Factor Verification',
                flash: res.locals.flash,
                errors: { token: ['Invalid verification code.'] },
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        const userId = req.session.pendingTwoFactorUserId;
        clearPendingTwoFactor(req);
        await regenerateSession(req);
        setAuthSession(req, userId);
        (0, middleware_1.flash)(req, 'success', 'Two-factor verification complete.');
        res.redirect('/dashboard');
    });
    app.get('/dashboard', middleware_1.requireAuth, (req, res) => {
        const user = (0, db_1.getUserById)(req.session.userId);
        if (!user) {
            (0, middleware_1.flash)(req, 'error', 'Session expired. Please log in again.');
            res.redirect('/login');
            return;
        }
        res.render('dashboard', {
            title: 'Dashboard',
            flash: res.locals.flash,
            user,
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.post('/logout', middleware_1.requireAuth, (req, res) => {
        req.session.destroy((error) => {
            if (error) {
                res.status(500).render('message', {
                    title: 'Logout failed',
                    heading: 'Logout failed',
                    message: 'We could not sign you out right now.',
                    flash: res.locals.flash,
                    currentUserId: null,
                    csrfToken: res.locals.csrfToken,
                });
                return;
            }
            res.clearCookie('secure_login_sid');
            res.redirect('/');
        });
    });
    app.get('/two-factor/setup', middleware_1.requireAuth, async (req, res) => {
        const user = (0, db_1.getUserById)(req.session.userId);
        if (!user) {
            (0, middleware_1.flash)(req, 'error', 'Session expired. Please log in again.');
            res.redirect('/login');
            return;
        }
        const secret = (0, auth_1.createTwoFactorSecret)(user.email);
        const otpauth = (0, auth_1.createTwoFactorKeyUri)(user.email, secret);
        const qrCodeDataUrl = await qrcode_1.default.toDataURL(otpauth);
        req.session.twoFactorTempSecret = secret;
        res.render('two-factor-setup', {
            title: 'Set Up Two-Factor Authentication',
            flash: res.locals.flash,
            qrCodeDataUrl,
            setupSecret: secret,
            errors: {},
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.post('/two-factor/setup', middleware_1.requireAuth, async (req, res) => {
        const parsed = validation_1.totpSchema.safeParse({ token: req.body.token });
        const user = (0, db_1.getUserById)(req.session.userId);
        if (!user || !req.session.twoFactorTempSecret) {
            (0, middleware_1.flash)(req, 'error', 'Two-factor setup expired. Please try again.');
            res.redirect('/two-factor/setup');
            return;
        }
        if (!parsed.success) {
            const otpauth = (0, auth_1.createTwoFactorKeyUri)(user.email, req.session.twoFactorTempSecret);
            const qrCodeDataUrl = await qrcode_1.default.toDataURL(otpauth);
            res.status(400).render('two-factor-setup', {
                title: 'Set Up Two-Factor Authentication',
                flash: res.locals.flash,
                qrCodeDataUrl,
                setupSecret: req.session.twoFactorTempSecret,
                errors: parsed.error.flatten().fieldErrors,
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        const validToken = (0, auth_1.verifyTwoFactorToken)(parsed.data.token, req.session.twoFactorTempSecret);
        if (!validToken) {
            const otpauth = (0, auth_1.createTwoFactorKeyUri)(user.email, req.session.twoFactorTempSecret);
            const qrCodeDataUrl = await qrcode_1.default.toDataURL(otpauth);
            res.status(401).render('two-factor-setup', {
                title: 'Set Up Two-Factor Authentication',
                flash: res.locals.flash,
                qrCodeDataUrl,
                setupSecret: req.session.twoFactorTempSecret,
                errors: { token: ['That code did not match.'] },
                currentUserId: req.session.userId ?? null,
                csrfToken: res.locals.csrfToken,
            });
            return;
        }
        (0, db_1.enableTwoFactor)(user.id, req.session.twoFactorTempSecret);
        delete req.session.twoFactorTempSecret;
        (0, middleware_1.flash)(req, 'success', 'Two-factor authentication is now enabled.');
        res.redirect('/dashboard');
    });
    app.get('/health', (_req, res) => {
        res.json({ ok: true });
    });
    app.use((req, res) => {
        res.status(404).render('message', {
            title: 'Not found',
            heading: 'Page not found',
            message: 'The page you requested does not exist.',
            flash: res.locals.flash,
            currentUserId: req.session.userId ?? null,
            csrfToken: res.locals.csrfToken,
        });
    });
    app.use((error, _req, res, _next) => {
        console.error(error);
        res.status(500).render('message', {
            title: 'Server error',
            heading: 'Something went wrong',
            message: 'An unexpected error occurred.',
            flash: res.locals.flash,
            currentUserId: null,
            csrfToken: res.locals.csrfToken,
        });
    });
    return app;
}
