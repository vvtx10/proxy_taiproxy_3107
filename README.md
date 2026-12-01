# VTX Proxy Manager V2 starter

This is a key-management dashboard/backend starter based on the uploaded VTX PROXY V3 VIP HTML.

## Deploy
1. Create a PostgreSQL database (Railway PostgreSQL recommended).
2. Set variables: `DATABASE_URL`, `JWT_SECRET` (long random value), `ADMIN_USERNAME`, `ADMIN_PASSWORD_HASH`.
3. Deploy this folder as a Node service. Start command: `npm start`.
4. Frontend calls same-origin `/api` endpoints.

Generate bcrypt password hash locally using `node -e "import('bcryptjs').then(async b=>console.log(await b.default.hash('YOUR_PASSWORD',12)))"` after npm install. Do not store plaintext admin password in source.

The API manages keys and validates key state only. It does not provide game-cheat, aim-assist, or unauthorized game modification functionality. It does not itself run a proxy tunnel; actual proxy service requires separately configured, lawful proxy infrastructure.
