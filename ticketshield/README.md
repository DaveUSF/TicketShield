# TicketShield

A full-stack event ticketing and security MVP. It includes:
- Customer registration and login (JWT + bcrypt)
- Event discovery and ticket checkout
- One-time QR ticket tokens with server-side validation/check-in
- Organizer/admin dashboard with security events and risk flags
- Basic rate limiting and bot-like checkout behavior detection
- PostgreSQL support, with SQLite for local development

## Requirements
- Python 3.11+
- Node.js 20+
- PostgreSQL (optional for local demo; SQLite is the default)

## Run the backend
```bash
cd backend
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env   # Windows
# cp .env.example .env   # macOS/Linux
uvicorn app.main:app --reload
```
API docs: http://127.0.0.1:8000/docs

The backend creates demo events on first startup:
- Tampa Bay Tech & Security Summit
- Houston Live Music Night
- Future of AI Conference

Demo admin:
- Email: `admin@ticketshield.local`
- Password: `ChangeMe123!`

## Run the frontend
In another terminal:
```bash
cd frontend
npm install
npm run dev
```
Open http://localhost:5173.

## Configure PostgreSQL
Set `DATABASE_URL` in `backend/.env`:
```env
DATABASE_URL=postgresql+psycopg://ticketshield:yourpassword@localhost:5432/ticketshield
```
For local development, leave the default SQLite URL.

## Important production work still required
This is a functional starter MVP, not a production-certified ticketing or fraud-prevention system. Before handling real money or high-demand events:
1. Integrate a PCI-compliant payment provider (e.g. Stripe Checkout); do not store card data.
2. Replace the demo admin password and set a long random `JWT_SECRET`.
3. Use HTTPS, managed secrets, database backups, monitoring, and security reviews.
4. Add CAPTCHA/device reputation and stronger behavioral detection.
5. Add email verification, password reset, account recovery, and MFA.
6. Use a signed, rotating QR payload or provider-backed ticket wallet; avoid exposing raw ticket tokens.
7. Add migrations (Alembic), tests, audit retention policies, and load testing.
8. Review local ticketing, privacy, tax, refund, and consumer-protection requirements.

The current checkout is a demo checkout: it creates a ticket but does not charge a payment method.
