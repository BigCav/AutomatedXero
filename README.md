# AutomatedXero

Local bridge service to create **Xero draft invoices** and prepare for **MaintainX -> Xero** automation.

## Xero App Settings

Use these values in Xero App Management:

- Company or application URL: `https://localhost`
- OAuth 2.0 redirect URI: `http://localhost:9876/callback`

## Setup

1. Install dependencies:
   ```bash
   npm install
   ```
2. Start the service:
   ```bash
   npm start
   ```
3. Connect Xero in your browser:
   ```text
   http://localhost:9876/auth/xero
   ```
4. After successful auth, tokens are saved to `tokens.json`.

## Auth Modes

- `XERO_AUTH_MODE=web` (recommended for standard apps)  
  For regular Xero OAuth apps (`authorization_code` grant). Requires callback redirect URI.  
  For apps created on/after 2 March 2026, use granular scopes like `accounting.invoices` instead of `accounting.transactions`.

- `XERO_AUTH_MODE=custom`  
  For Xero **Custom Connection** apps (`client_credentials` grant). No browser consent redirect is required.  
  Uses `XERO_CUSTOM_SCOPES` (optional; leave blank unless your app supports requested scopes).

## Endpoints

- `GET /health`  
  Quick status check.

- `GET /`  
  Mock MaintainX job interface (HTML page).

- `GET /settings.html`  
  Parts settings page for creating/removing parts.

- `GET /auth/xero`  
  Initializes auth:
  - custom mode: gets a client credentials token
  - web mode: starts OAuth consent flow

- `GET /callback`  
  OAuth redirect endpoint for `XERO_AUTH_MODE=web`.

- `POST /xero/draft-invoice`  
  Creates a Xero draft invoice from JSON payload.

- `POST /webhooks/maintainx/job-created`  
  Accepts a MaintainX-like job payload and maps it to a Xero draft invoice.

- `POST /maintainx/subscriptions/work-order-in-progress`  
  Creates a MaintainX webhook subscription for `WORK_ORDER_STATUS_CHANGE` filtered to `IN_PROGRESS`.
  Uses `MAINTAINX_WEBHOOK_URL` from `.env` or a request body URL:
  ```json
  { "url": "https://your-public-domain/webhooks/maintainx/work-order-status-change" }
  ```

- `POST /webhooks/maintainx/work-order-status-change`  
  Receives MaintainX work order status-change events.
  If `newStatus=IN_PROGRESS`, it fetches the work order (including parts), parses the title, and creates a Xero draft invoice.

- `POST /mock/maintainx/in-progress`  
  Parses title format `Contact - company (carregistration) jobdescription - PO/PO Number`, sets Xero contact to `Contact`, sets reference to `PO/PO Number company carregistration` (no extra `PO` prefix added), builds the first invoice description line as:
  - `PO/PO Number company carregistration`
  - newline + `jobdescription`
  - newline + manual description from UI (if provided)
  Then appends selected parts under it and forces `Amounts are = No Tax`.

- `GET /api/parts`  
  Returns parts catalog used by mock UI.

- `POST /api/parts`  
  Adds a part to catalog.

- `DELETE /api/parts/:id`  
  Deletes a part from catalog.

## Example: Create Draft Invoice

```bash
curl -X POST http://localhost:9876/xero/draft-invoice ^
  -H "Content-Type: application/json" ^
  -d "{\"contactName\":\"ACME Ltd\",\"reference\":\"MX-123\",\"description\":\"Pump repair\",\"quantity\":1,\"unitAmount\":250}"
```

## Security Notes

- `.env` and `tokens.json` are ignored by git.
- Keep your client secret private and rotate it if it has been shared publicly.
- If you see `unauthorized_client` / `Invalid scope for client`, your Xero app type and auth mode likely do not match.
