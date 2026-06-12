"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.passwordPolicyHint = exports.totpSchema = exports.loginSchema = exports.registrationSchema = void 0;
const zod_1 = require("zod");
exports.registrationSchema = zod_1.z.object({
    email: zod_1.z.string().trim().email().max(254),
    password: zod_1.z.string().min(12).max(128),
});
exports.loginSchema = zod_1.z.object({
    email: zod_1.z.string().trim().email().max(254),
    password: zod_1.z.string().min(1).max(128),
});
exports.totpSchema = zod_1.z.object({
    token: zod_1.z.string().trim().regex(/^\d{6}$/),
});
exports.passwordPolicyHint = 'Password must be at least 12 characters long.';
