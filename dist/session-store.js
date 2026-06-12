"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.SQLiteSessionStore = void 0;
const express_session_1 = __importDefault(require("express-session"));
const db_1 = require("./db");
function sessionExpiresAt(data) {
    const cookieExpires = data.cookie.expires;
    if (cookieExpires instanceof Date) {
        return cookieExpires.getTime();
    }
    const maxAge = data.cookie.originalMaxAge;
    return Date.now() + (typeof maxAge === 'number' ? maxAge : 1000 * 60 * 60 * 2);
}
class SQLiteSessionStore extends express_session_1.default.Store {
    get(sid, callback) {
        try {
            const row = (0, db_1.getSessionRow)(sid);
            if (!row) {
                callback();
                return;
            }
            if (row.expires < Date.now()) {
                (0, db_1.deleteSessionRow)(sid);
                callback();
                return;
            }
            callback(undefined, JSON.parse(row.data));
        }
        catch (error) {
            callback(error);
        }
    }
    set(sid, sessionData, callback) {
        try {
            const data = JSON.stringify(sessionData);
            const expires = sessionExpiresAt(sessionData);
            (0, db_1.upsertSessionRow)(sid, data, expires);
            callback?.();
        }
        catch (error) {
            callback?.(error);
        }
    }
    destroy(sid, callback) {
        try {
            (0, db_1.deleteSessionRow)(sid);
            callback?.();
        }
        catch (error) {
            callback?.(error);
        }
    }
    touch(sid, sessionData, callback) {
        try {
            const data = JSON.stringify(sessionData);
            const expires = sessionExpiresAt(sessionData);
            (0, db_1.upsertSessionRow)(sid, data, expires);
            callback?.();
        }
        catch {
            callback?.();
        }
    }
}
exports.SQLiteSessionStore = SQLiteSessionStore;
