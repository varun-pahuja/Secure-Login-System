"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.flash = flash;
exports.consumeFlash = consumeFlash;
exports.attachCsrfToken = attachCsrfToken;
exports.verifyCsrf = verifyCsrf;
exports.requireAuth = requireAuth;
exports.attachFlash = attachFlash;
const auth_1 = require("./auth");
const mutatingMethods = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
function flash(req, type, message) {
    req.session.flash = { type, message };
}
function consumeFlash(req) {
    const flashMessage = req.session.flash;
    delete req.session.flash;
    return flashMessage;
}
function attachCsrfToken(req, res, next) {
    if (!req.session.csrfToken) {
        req.session.csrfToken = (0, auth_1.createCsrfToken)();
    }
    res.locals.csrfToken = req.session.csrfToken;
    next();
}
function verifyCsrf(req, res, next) {
    if (!mutatingMethods.has(req.method)) {
        next();
        return;
    }
    const submittedToken = typeof req.body?.csrfToken === 'string' ? req.body.csrfToken : req.get('x-csrf-token');
    if (!submittedToken || !req.session.csrfToken || submittedToken !== req.session.csrfToken) {
        res.status(403).render('message', {
            title: 'Forbidden',
            heading: 'Request blocked',
            message: 'The request could not be verified.',
            flash: consumeFlash(req),
        });
        return;
    }
    next();
}
function requireAuth(req, res, next) {
    if (!req.session.userId) {
        flash(req, 'error', 'Please log in first.');
        res.redirect('/login');
        return;
    }
    next();
}
function attachFlash(req, res, next) {
    res.locals.flash = consumeFlash(req);
    next();
}
