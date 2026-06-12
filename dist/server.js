"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const app_1 = require("./app");
const db_1 = require("./db");
async function main() {
    await (0, db_1.initializeDatabase)();
    const app = (0, app_1.createApp)();
    const port = Number(process.env.PORT ?? 3000);
    app.listen(port, () => {
        console.log(`Secure login app running on http://localhost:${port}`);
    });
}
void main();
