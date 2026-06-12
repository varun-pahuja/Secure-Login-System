"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.normalizeEmail = normalizeEmail;
exports.hashPassword = hashPassword;
exports.verifyPassword = verifyPassword;
exports.createTwoFactorSecret = createTwoFactorSecret;
exports.createTwoFactorKeyUri = createTwoFactorKeyUri;
exports.verifyTwoFactorToken = verifyTwoFactorToken;
exports.createCsrfToken = createCsrfToken;
const bcryptjs_1 = __importDefault(require("bcryptjs"));
const otplib_1 = require("otplib");
const crypto_1 = require("crypto");
otplib_1.authenticator.options = {
    step: 30,
    digits: 6,
    window: 1,
};
function normalizeEmail(email) {
    return email.trim().toLowerCase();
}
async function hashPassword(password) {
    return bcryptjs_1.default.hash(password, 12);
}
async function verifyPassword(password, passwordHash) {
    return bcryptjs_1.default.compare(password, passwordHash);
}
function createTwoFactorSecret(_email) {
    return otplib_1.authenticator.generateSecret();
}
function createTwoFactorKeyUri(email, secret) {
    return otplib_1.authenticator.keyuri(email, 'Secure Login App', secret);
}
function verifyTwoFactorToken(token, secret) {
    return otplib_1.authenticator.check(token, secret);
}
function createCsrfToken() {
    return (0, crypto_1.randomBytes)(32).toString('hex');
}
