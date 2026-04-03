const fs = require("fs/promises");
const path = require("path");
const crypto = require("crypto");

const dotenv = require("dotenv");
const express = require("express");
const { XeroClient } = require("xero-node");

dotenv.config();

const AUTH_MODE = (process.env.XERO_AUTH_MODE || "custom").toLowerCase();
const SUPPORTED_AUTH_MODES = new Set(["custom", "web"]);

if (!SUPPORTED_AUTH_MODES.has(AUTH_MODE)) {
  throw new Error('XERO_AUTH_MODE must be "custom" or "web".');
}

const REQUIRED_ENV = ["XERO_CLIENT_ID", "XERO_CLIENT_SECRET"];
if (AUTH_MODE === "web") {
  REQUIRED_ENV.push("XERO_REDIRECT_URI");
}

const missingEnv = REQUIRED_ENV.filter((key) => !process.env[key]);

if (missingEnv.length > 0) {
  throw new Error(`Missing required environment variables: ${missingEnv.join(", ")}`);
}

const PORT = Number(process.env.PORT || 9876);
const TOKEN_FILE = path.resolve(process.cwd(), "tokens.json");
const PARTS_FILE = path.resolve(process.cwd(), "parts.json");
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");
const MAINTAINX_API_BASE_URL = (process.env.MAINTAINX_API_BASE_URL || "https://api.getmaintainx.com/v1").replace(/\/+$/, "");
const MAINTAINX_API_KEY = String(process.env.MAINTAINX_API_KEY || "").trim();
const MAINTAINX_ORGANIZATION_ID = String(process.env.MAINTAINX_ORGANIZATION_ID || "").trim();
const MAINTAINX_WEBHOOK_SECRET = String(process.env.MAINTAINX_WEBHOOK_SECRET || "").trim();
const MAINTAINX_EVENT_TTL_MS = 24 * 60 * 60 * 1000;
const DEFAULT_SCOPES =
  "openid profile email offline_access accounting.invoices accounting.contacts";
const DEFAULT_CUSTOM_SCOPES = "";
const scopes = (process.env.XERO_SCOPES || DEFAULT_SCOPES)
  .split(/\s+/)
  .map((scope) => scope.trim())
  .filter(Boolean);
const customScopes = (process.env.XERO_CUSTOM_SCOPES || DEFAULT_CUSTOM_SCOPES)
  .split(/\s+/)
  .map((scope) => scope.trim())
  .filter(Boolean);

const xeroConfig = {
  clientId: process.env.XERO_CLIENT_ID,
  clientSecret: process.env.XERO_CLIENT_SECRET,
};

if (AUTH_MODE === "web") {
  xeroConfig.redirectUris = [process.env.XERO_REDIRECT_URI];
  xeroConfig.scopes = scopes;
} else {
  xeroConfig.grantType = "client_credentials";
  xeroConfig.scopes = customScopes;
}

const xero = new XeroClient(xeroConfig);
const processedMaintainXEvents = new Map();

const app = express();
app.use(express.static(PUBLIC_DIR));
app.use(
  express.json({
    limit: "2mb",
    verify: (req, _res, buf) => {
      req.rawBody = buf.toString("utf8");
    },
  })
);

async function readTokenSet() {
  try {
    const file = await fs.readFile(TOKEN_FILE, "utf8");
    return JSON.parse(file);
  } catch (error) {
    if (error.code === "ENOENT") {
      return null;
    }

    throw error;
  }
}

async function writeTokenSet(tokenSet) {
  await fs.writeFile(TOKEN_FILE, JSON.stringify(tokenSet, null, 2), "utf8");
}

function normalizePart(input) {
  return {
    id: String(input.id || ""),
    name: String(input.name || "").trim(),
    unitAmount: Number(input.unitAmount ?? 0),
    accountCode: input.accountCode ? String(input.accountCode).trim() : undefined,
    taxType: input.taxType ? String(input.taxType).trim() : undefined,
  };
}

function isValidPart(part) {
  return Boolean(
    part &&
    part.id &&
    part.name &&
    Number.isFinite(part.unitAmount) &&
    part.unitAmount >= 0
  );
}

async function readPartsCatalog() {
  try {
    const file = await fs.readFile(PARTS_FILE, "utf8");
    const parsed = JSON.parse(file);
    if (!Array.isArray(parsed)) {
      return [];
    }

    return parsed
      .map(normalizePart)
      .filter(isValidPart);
  } catch (error) {
    if (error.code === "ENOENT") {
      return [];
    }

    throw error;
  }
}

async function writePartsCatalog(parts) {
  await fs.writeFile(PARTS_FILE, JSON.stringify(parts, null, 2), "utf8");
}

function createPart(payload) {
  const part = normalizePart({
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    name: payload.name,
    unitAmount: payload.unitAmount,
    accountCode: payload.accountCode,
    taxType: payload.taxType,
  });

  if (!part.name) {
    throw new Error("Part name is required.");
  }

  if (!Number.isFinite(part.unitAmount) || part.unitAmount < 0) {
    throw new Error("Part unitAmount must be a number greater than or equal to 0.");
  }

  return part;
}

async function getCustomConnectionToken() {
  const basic = Buffer.from(
    `${process.env.XERO_CLIENT_ID}:${process.env.XERO_CLIENT_SECRET}`
  ).toString("base64");

  const body = new URLSearchParams({
    grant_type: "client_credentials",
  });
  if (customScopes.length > 0) {
    body.set("scope", customScopes.join(" "));
  }

  const response = await fetch("https://identity.xero.com/connect/token", {
    method: "POST",
    headers: {
      Authorization: `Basic ${basic}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: body.toString(),
  });

  let responseBody = {};
  try {
    responseBody = await response.json();
  } catch (_error) {
    responseBody = {};
  }

  if (!response.ok) {
    const error = new Error(`Failed to acquire Xero client credentials token (${response.status}).`);
    error.response = {
      statusCode: response.status,
      body: responseBody,
      headers: Object.fromEntries(response.headers.entries()),
    };
    throw error;
  }

  const expiresIn = Number(responseBody.expires_in || 1800);
  return {
    ...responseBody,
    expires_at: Math.floor(Date.now() / 1000) + expiresIn,
  };
}

async function ensureTokenSet() {
  if (AUTH_MODE === "custom") {
    const tokenSet = await readTokenSet();

    if (tokenSet) {
      xero.setTokenSet(tokenSet);
      const expiresAt = Number(tokenSet.expires_at || 0);
      const now = Math.floor(Date.now() / 1000);
      const tokenScopes = Array.isArray(tokenSet.scope)
        ? tokenSet.scope
        : String(tokenSet.scope || "")
          .split(/\s+/)
          .map((scope) => scope.trim())
          .filter(Boolean);
      const hasRequiredScopes = customScopes.every((scope) => tokenScopes.includes(scope));

      if (expiresAt > 0 && now < expiresAt - 60 && hasRequiredScopes) {
        return;
      }
    }

    const freshTokenSet = await getCustomConnectionToken();
    await writeTokenSet(freshTokenSet);
    xero.setTokenSet(freshTokenSet);
    return;
  }

  const tokenSet = await readTokenSet();

  if (!tokenSet) {
    throw new Error("Xero is not connected yet. Visit /auth/xero first.");
  }

  xero.setTokenSet(tokenSet);
  const expiresAt = Number(tokenSet.expires_at || 0);
  const now = Math.floor(Date.now() / 1000);

  if (expiresAt > 0 && now >= expiresAt - 60) {
    if (!tokenSet.refresh_token) {
      throw new Error("Xero token is expired and refresh token is missing. Reconnect via /auth/xero.");
    }

    await xero.initialize();
    const refreshedTokenSet = await xero.refreshToken();
    await writeTokenSet(refreshedTokenSet);
    xero.setTokenSet(refreshedTokenSet);
  }
}

async function resolveTenantId() {
  if (AUTH_MODE === "custom") {
    return "";
  }

  if (process.env.XERO_TENANT_ID) {
    return process.env.XERO_TENANT_ID;
  }

  const tenantList = await xero.updateTenants(false);
  const tenants = Array.isArray(tenantList) && tenantList.length > 0 ? tenantList : xero.tenants;

  if (!tenants || tenants.length === 0) {
    throw new Error("No Xero tenant found. Connect to an organisation and retry.");
  }

  return tenants[0].tenantId;
}

function cleanObject(input) {
  return Object.fromEntries(
    Object.entries(input).filter(([, value]) => value !== undefined && value !== null)
  );
}

function toDateString(value) {
  if (!value) {
    return undefined;
  }

  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return undefined;
  }

  return date.toISOString().slice(0, 10);
}

function normalizeLineItem(raw) {
  const quantity = Number(raw.quantity ?? 1);
  const unitAmount = Number(raw.unitAmount ?? raw.amount ?? 0);

  return cleanObject({
    description: raw.description || "MaintainX job line item",
    quantity: Number.isFinite(quantity) ? quantity : 1,
    unitAmount: Number.isFinite(unitAmount) ? unitAmount : 0,
    accountCode: raw.accountCode || process.env.XERO_REVENUE_ACCOUNT_CODE || undefined,
    taxType: "NONE",
  });
}

function createDraftInvoicePayload(payload) {
  const reference = payload.reference || payload.id || payload.jobId || `MX-${Date.now()}`;
  const contactName = payload.contactName || payload.customerName || process.env.XERO_DEFAULT_CONTACT_NAME;

  if (!contactName) {
    throw new Error("No contactName provided and XERO_DEFAULT_CONTACT_NAME is not set.");
  }

  const rawLineItems = Array.isArray(payload.lineItems) && payload.lineItems.length > 0
    ? payload.lineItems
    : [
      {
        description: payload.description || payload.title || `MaintainX job ${reference}`,
        quantity: payload.quantity ?? 1,
        unitAmount: payload.unitAmount ?? payload.amount ?? 0,
      },
    ];

  const lineItems = rawLineItems.map(normalizeLineItem);

  return cleanObject({
    type: "ACCREC",
    status: "DRAFT",
    lineAmountTypes: "NoTax",
    contact: { name: contactName },
    reference: String(reference),
    date: toDateString(payload.date) || new Date().toISOString().slice(0, 10),
    dueDate: toDateString(payload.dueDate),
    lineItems,
  });
}

function mapMaintainXJobToInvoicePayload(body) {
  const job = body.job || body.data || body;

  return cleanObject({
    id: job.id || job.workOrderId || job.work_order_id,
    reference: job.reference || (job.id ? `MX-${job.id}` : undefined),
    title: job.title || job.name,
    description: job.description || job.summary || job.title,
    contactName:
      (job.customer && job.customer.name) ||
      (job.location && job.location.name) ||
      process.env.XERO_DEFAULT_CONTACT_NAME,
    amount: job.totalCost || job.total_cost || job.estimatedCost || job.estimated_cost || 0,
    date: job.createdAt || job.created_at || new Date().toISOString(),
    dueDate: job.dueDate || job.due_date,
  });
}

function parseMaintainXTitle(title) {
  if (typeof title !== "string" || !title.trim()) {
    throw new Error('Title is required. Expected format: "Contact - company (carregistration) jobdescription - PO/PO Number".');
  }

  const pattern = /^\s*([^-]+?)\s*-\s*([^(]+?)\s*\(([^)]+)\)\s*(.*?)\s*-\s*(.+?)\s*$/i;
  const match = title.match(pattern);

  if (!match) {
    throw new Error('Invalid title format. Use: "Contact - company (carregistration) jobdescription - PO/PO Number".');
  }

  const [, contactRaw, clientNameRaw, registrationRaw, jobDescriptionRaw, poTokenRaw] = match;
  const contact = contactRaw.trim();
  const clientName = clientNameRaw.trim();
  const registration = registrationRaw.trim();
  const jobDescription = jobDescriptionRaw.trim();
  const poToken = poTokenRaw.trim();

  if (!contact || !clientName || !registration || !jobDescription || !poToken) {
    throw new Error("Contact, client name, car registration, job description, and PO/PO number are required in the title.");
  }

  return {
    contact,
    clientName,
    registration,
    jobDescription,
    poToken,
    reference: `${poToken} ${clientName} ${registration}`.trim(),
  };
}

function getNextUpcomingTwentiethDateString(now = new Date()) {
  const date = new Date(now);
  const currentDay = date.getDate();
  const year = date.getFullYear();
  const month = date.getMonth();
  const targetMonth = currentDay >= 20 ? month + 1 : month;
  const target = new Date(year, targetMonth, 20);
  return target.toISOString().slice(0, 10);
}

function mapPartsUsedToLineItems(partsUsed) {
  if (!Array.isArray(partsUsed)) {
    return [];
  }

  return partsUsed
    .map((item) => {
      const quantity = Number(item.quantity ?? 1);
      const unitAmount = Number(item.unitAmount ?? 0);
      const name = String(item.name || "").trim();

      if (!name || !Number.isFinite(quantity) || quantity <= 0 || !Number.isFinite(unitAmount)) {
        return null;
      }

      return cleanObject({
        description: name,
        quantity,
        unitAmount,
        accountCode: item.accountCode || process.env.XERO_REVENUE_ACCOUNT_CODE || undefined,
        taxType: item.taxType || undefined,
      });
    })
    .filter(Boolean);
}

function buildInProgressDescription(parsedTitle, description) {
  if (description) {
    return `${parsedTitle.reference}\n\n${parsedTitle.jobDescription}\n\n${description}`;
  }

  return `${parsedTitle.reference}\n\n${parsedTitle.jobDescription}`;
}

function mapMaintainXPartsToPartsUsed(parts) {
  if (!Array.isArray(parts)) {
    return [];
  }

  return parts
    .map((part) => {
      const name = String(part.name || part.title || part.description || "").trim();
      const quantity = Number(part.quantityUsed ?? part.quantity ?? 1);
      const rawAmount = Number(
        part.unitCost !== undefined
          ? part.unitCost
          : part.costPerUnit !== undefined
            ? part.costPerUnit
            : part.unitAmount ?? part.amount ?? 0
      );
      const unitAmount = Number.isFinite(rawAmount)
        ? (part.unitCost !== undefined || part.costPerUnit !== undefined ? rawAmount / 100 : rawAmount)
        : 0;

      if (!name || !Number.isFinite(quantity) || quantity <= 0 || !Number.isFinite(unitAmount)) {
        return null;
      }

      return {
        name,
        quantity,
        unitAmount,
        accountCode: part.accountCode || process.env.XERO_REVENUE_ACCOUNT_CODE || undefined,
        taxType: "NONE",
      };
    })
    .filter(Boolean);
}

function parseMaintainXSignatureHeader(headerValue) {
  const result = {
    timestamp: null,
    signatures: [],
  };

  if (!headerValue) {
    return result;
  }

  const segments = String(headerValue)
    .split(",")
    .map((segment) => segment.trim())
    .filter(Boolean);

  for (const segment of segments) {
    const [key, ...rest] = segment.split("=");
    const value = rest.join("=").trim();
    if (!key || !value) {
      continue;
    }

    if (key === "t") {
      result.timestamp = value;
      continue;
    }

    if (key === "v1") {
      result.signatures.push(value);
    }
  }

  return result;
}

function matchesSignatureHex(expectedHex, incomingHexList) {
  const expectedBuffer = Buffer.from(expectedHex, "hex");

  for (const incoming of incomingHexList) {
    if (!/^[a-fA-F0-9]+$/.test(incoming)) {
      continue;
    }

    const incomingBuffer = Buffer.from(incoming, "hex");
    if (incomingBuffer.length !== expectedBuffer.length) {
      continue;
    }

    if (crypto.timingSafeEqual(expectedBuffer, incomingBuffer)) {
      return true;
    }
  }

  return false;
}

function verifyMaintainXWebhookBodySignature(req) {
  if (!MAINTAINX_WEBHOOK_SECRET) {
    return true;
  }

  const signatureHeader = req.headers["x-maintainx-webhook-body-signature"];
  const parsedHeader = parseMaintainXSignatureHeader(signatureHeader);
  const rawBody = typeof req.rawBody === "string" ? req.rawBody : JSON.stringify(req.body || {});
  const timestampSeconds = Number(parsedHeader.timestamp);

  if (!parsedHeader.timestamp || !Number.isFinite(timestampSeconds) || parsedHeader.signatures.length === 0) {
    return false;
  }

  const nowSeconds = Math.floor(Date.now() / 1000);
  const maxAgeSeconds = 300;
  if (Math.abs(nowSeconds - timestampSeconds) > maxAgeSeconds) {
    return false;
  }

  const signedPayload = `${parsedHeader.timestamp}.${rawBody}`;
  const expectedSignature = crypto
    .createHmac("sha256", MAINTAINX_WEBHOOK_SECRET)
    .update(signedPayload, "utf8")
    .digest("hex");

  return matchesSignatureHex(expectedSignature, parsedHeader.signatures);
}

function cleanupProcessedMaintainXEvents(nowMs = Date.now()) {
  for (const [key, expiresAtMs] of processedMaintainXEvents.entries()) {
    if (expiresAtMs <= nowMs) {
      processedMaintainXEvents.delete(key);
    }
  }
}

function isMaintainXEventAlreadyProcessed(eventKey) {
  cleanupProcessedMaintainXEvents();
  const expiresAtMs = processedMaintainXEvents.get(eventKey);
  if (!expiresAtMs) {
    return false;
  }

  if (expiresAtMs <= Date.now()) {
    processedMaintainXEvents.delete(eventKey);
    return false;
  }

  return true;
}

function markMaintainXEventProcessed(eventKey) {
  cleanupProcessedMaintainXEvents();
  processedMaintainXEvents.set(eventKey, Date.now() + MAINTAINX_EVENT_TTL_MS);
}

async function maintainxApiRequest(endpoint, options = {}) {
  if (!MAINTAINX_API_KEY) {
    throw new Error("MAINTAINX_API_KEY is not set.");
  }

  const method = options.method || "GET";
  const organizationId = options.organizationId || MAINTAINX_ORGANIZATION_ID || undefined;
  const body = options.body;
  const pathPart = endpoint.startsWith("/") ? endpoint : `/${endpoint}`;
  const url = `${MAINTAINX_API_BASE_URL}${pathPart}`;

  const headers = {
    Accept: "application/json",
    Authorization: `bearer ${MAINTAINX_API_KEY}`,
  };

  if (organizationId) {
    headers["x-organization-id"] = String(organizationId);
  }

  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  const response = await fetch(url, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const responseText = await response.text();
  let responseBody;
  if (responseText.trim()) {
    try {
      responseBody = JSON.parse(responseText);
    } catch (_error) {
      responseBody = responseText;
    }
  } else {
    responseBody = null;
  }

  if (!response.ok) {
    const error = new Error(`MaintainX API request failed (${response.status}).`);
    error.response = {
      statusCode: response.status,
      body: responseBody,
      headers: Object.fromEntries(response.headers.entries()),
    };
    throw error;
  }

  return responseBody;
}

async function fetchMaintainXWorkOrder(workOrderId, organizationId) {
  const encodedId = encodeURIComponent(String(workOrderId));
  const responseBody = await maintainxApiRequest(`/workorders/${encodedId}?expand=parts`, {
    organizationId,
  });

  if (responseBody && responseBody.workOrder) {
    return responseBody.workOrder;
  }

  return responseBody;
}

async function createInProgressDraftInvoice(payload) {
  await ensureTokenSet();
  const tenantId = await resolveTenantId();

  const parsedTitle = parseMaintainXTitle(payload.title);
  const description = String(payload.description || "").trim();
  const dueDate = payload.dueDate || getNextUpcomingTwentiethDateString();
  const partsLineItems = mapPartsUsedToLineItems(payload.partsUsed);
  const descriptionText = buildInProgressDescription(parsedTitle, description);
  const lineItems = [
    {
      description: descriptionText,
      quantity: 1,
      unitAmount: 0,
    },
    ...partsLineItems,
  ];

  const invoicePayload = createDraftInvoicePayload({
    title: payload.title,
    contactName: parsedTitle.contact,
    reference: parsedTitle.reference,
    dueDate,
    lineItems,
  });

  const response = await xero.accountingApi.createInvoices(tenantId, {
    invoices: [invoicePayload],
  });
  const invoice = response.body && Array.isArray(response.body.invoices)
    ? response.body.invoices[0]
    : null;

  return {
    tenantId,
    parsedTitle,
    partsLineItems,
    invoice,
  };
}

app.get("/health", (_req, res) => {
  res.json({
    ok: true,
    authMode: AUTH_MODE,
    redirectUri: process.env.XERO_REDIRECT_URI || null,
    port: PORT,
    maintainxConfigured: Boolean(MAINTAINX_API_KEY),
    maintainxOrganizationId: MAINTAINX_ORGANIZATION_ID || null,
    maintainxWebhookPath: "/webhooks/maintainx/work-order-status-change",
  });
});

app.get("/api/parts", async (_req, res, next) => {
  try {
    const parts = await readPartsCatalog();
    res.json({
      ok: true,
      parts,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/api/parts", async (req, res, next) => {
  try {
    const catalog = await readPartsCatalog();
    const part = createPart(req.body || {});
    const updatedCatalog = [...catalog, part];
    await writePartsCatalog(updatedCatalog);

    res.status(201).json({
      ok: true,
      part,
      parts: updatedCatalog,
    });
  } catch (error) {
    next(error);
  }
});

app.delete("/api/parts/:id", async (req, res, next) => {
  try {
    const id = String(req.params.id || "");
    const catalog = await readPartsCatalog();
    const updatedCatalog = catalog.filter((part) => part.id !== id);
    await writePartsCatalog(updatedCatalog);

    res.json({
      ok: true,
      parts: updatedCatalog,
    });
  } catch (error) {
    next(error);
  }
});

app.get("/auth/xero", async (_req, res, next) => {
  try {
    if (AUTH_MODE === "custom") {
      await ensureTokenSet();
      return res.status(200).send(
        [
          "Xero custom connection token acquired.",
          "You can now POST to /xero/draft-invoice, /mock/maintainx/in-progress, or /webhooks/maintainx/work-order-status-change.",
        ].join("\n")
      );
    }

    const consentUrl = await xero.buildConsentUrl();
    res.redirect(consentUrl);
  } catch (error) {
    next(error);
  }
});

app.get("/callback", async (req, res, next) => {
  try {
    if (AUTH_MODE === "custom") {
      return res.status(400).send(
        'Callback route is not used for custom connections. Set XERO_AUTH_MODE=web if you need OAuth redirect flow.'
      );
    }

    const tokenSet = await xero.apiCallback(req.url);
    xero.setTokenSet(tokenSet);
    await writeTokenSet(tokenSet);
    const tenants = await xero.updateTenants(false);

    const tenantIds = (Array.isArray(tenants) ? tenants : xero.tenants || [])
      .map((tenant) => tenant.tenantId)
      .filter(Boolean);

    res.status(200).send(
      [
        "Xero connection successful.",
        `Tenant IDs: ${tenantIds.join(", ") || "None returned yet"}`,
        "You can now POST to /xero/draft-invoice, /mock/maintainx/in-progress, or /webhooks/maintainx/work-order-status-change.",
      ].join("\n")
    );
  } catch (error) {
    next(error);
  }
});

app.post("/xero/draft-invoice", async (req, res, next) => {
  try {
    await ensureTokenSet();
    const tenantId = await resolveTenantId();
    const invoicePayload = createDraftInvoicePayload(req.body || {});

    const response = await xero.accountingApi.createInvoices(tenantId, {
      invoices: [invoicePayload],
    });

    const invoice = response.body && Array.isArray(response.body.invoices)
      ? response.body.invoices[0]
      : null;

    res.status(201).json({
      ok: true,
      tenantId,
      invoice,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/webhooks/maintainx/job-created", async (req, res, next) => {
  try {
    await ensureTokenSet();
    const tenantId = await resolveTenantId();

    const mappedPayload = mapMaintainXJobToInvoicePayload(req.body || {});
    const invoicePayload = createDraftInvoicePayload(mappedPayload);

    const response = await xero.accountingApi.createInvoices(tenantId, {
      invoices: [invoicePayload],
    });

    const invoice = response.body && Array.isArray(response.body.invoices)
      ? response.body.invoices[0]
      : null;

    res.status(201).json({
      ok: true,
      message: "MaintainX payload mapped to Xero draft invoice.",
      tenantId,
      invoice,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/maintainx/subscriptions/work-order-in-progress", async (req, res, next) => {
  try {
    const payload = req.body || {};
    const organizationId = payload.organizationId || MAINTAINX_ORGANIZATION_ID || undefined;
    const webhookUrl = String(payload.url || process.env.MAINTAINX_WEBHOOK_URL || "").trim();

    if (!webhookUrl) {
      throw new Error(
        "Webhook URL is required. Set MAINTAINX_WEBHOOK_URL in .env or pass {\"url\":\"https://...\"} in the request body."
      );
    }

    const subscription = await maintainxApiRequest("/subscriptions", {
      method: "POST",
      organizationId,
      body: {
        type: "WORK_ORDER_STATUS_CHANGE",
        url: webhookUrl,
        options: {
          serializeEntity: true,
        },
        filters: {
          oneOfStatuses: ["IN_PROGRESS"],
        },
      },
    });

    res.status(201).json({
      ok: true,
      message: "MaintainX webhook subscription created for IN_PROGRESS work orders.",
      webhookPath: "/webhooks/maintainx/work-order-status-change",
      subscription,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/webhooks/maintainx/work-order-status-change", async (req, res, next) => {
  try {
    if (!verifyMaintainXWebhookBodySignature(req)) {
      return res.status(401).json({
        ok: false,
        error: "Invalid MaintainX webhook signature.",
      });
    }

    const payload = req.body || {};
    const status = String(payload.newStatus || payload.newWorkOrder?.status || "").trim().toUpperCase();

    if (status !== "IN_PROGRESS") {
      return res.status(200).json({
        ok: true,
        ignored: true,
        reason: `newStatus is ${status || "UNKNOWN"}.`,
      });
    }

    const workOrderId = payload.workOrderId || payload.newWorkOrder?.id;
    if (!workOrderId) {
      throw new Error("MaintainX webhook payload is missing workOrderId.");
    }

    const eventKey = `${workOrderId}:${payload.occurredAt || ""}:${status}`;
    if (isMaintainXEventAlreadyProcessed(eventKey)) {
      return res.status(200).json({
        ok: true,
        ignored: true,
        reason: "Duplicate webhook event already processed.",
      });
    }

    const organizationId = payload.orgId || payload.organizationId || MAINTAINX_ORGANIZATION_ID || undefined;

    let workOrder = payload.newWorkOrder || null;
    if (MAINTAINX_API_KEY) {
      try {
        workOrder = await fetchMaintainXWorkOrder(workOrderId, organizationId);
      } catch (fetchError) {
        if (!workOrder) {
          throw fetchError;
        }
      }
    }

    if (!workOrder || !workOrder.title) {
      throw new Error(
        "Unable to resolve work order title. Ensure the webhook uses serializeEntity=true or MAINTAINX_API_KEY is configured."
      );
    }

    const partsUsed = mapMaintainXPartsToPartsUsed(workOrder.parts);
    const dueDate = toDateString(workOrder.dueDate) || getNextUpcomingTwentiethDateString();
    const result = await createInProgressDraftInvoice({
      title: workOrder.title,
      description: String(workOrder.description || "").trim(),
      dueDate,
      partsUsed,
    });

    markMaintainXEventProcessed(eventKey);

    res.status(201).json({
      ok: true,
      message: "MaintainX IN_PROGRESS webhook synced to Xero draft invoice.",
      workOrderId,
      tenantId: result.tenantId,
      parsedTitle: result.parsedTitle,
      invoice: result.invoice,
      partsUsed: result.partsLineItems,
    });
  } catch (error) {
    next(error);
  }
});

app.post("/mock/maintainx/in-progress", async (req, res, next) => {
  try {
    const payload = req.body || {};
    const result = await createInProgressDraftInvoice({
      title: payload.title,
      description: payload.description,
      dueDate: payload.dueDate || getNextUpcomingTwentiethDateString(),
      partsUsed: payload.partsUsed,
    });
    res.status(201).json({
      ok: true,
      message: "In Progress job pushed to Xero draft invoice.",
      tenantId: result.tenantId,
      parsedTitle: result.parsedTitle,
      partsUsed: result.partsLineItems,
      invoice: result.invoice,
    });
  } catch (error) {
    next(error);
  }
});

app.use((error, _req, res, _next) => {
  console.error(error);

  let parsedError = null;
  if (typeof error === "string") {
    try {
      parsedError = JSON.parse(error);
    } catch (_parseError) {
      parsedError = null;
    }
  }

  const responseObj =
    (error && error.response) ||
    (parsedError && parsedError.response) ||
    null;
  const statusCode = Number(
    (responseObj && (responseObj.statusCode || responseObj.status)) ||
    (error && (error.statusCode || error.status)) ||
    (parsedError && (parsedError.statusCode || parsedError.status))
  ) || 500;
  const safeStatus = statusCode >= 400 && statusCode <= 599 ? statusCode : 500;
  const errorMessage =
    (error && error.message) ||
    (parsedError && parsedError.message) ||
    (safeStatus >= 500 ? "Xero request failed." : "Request failed.");
  const rawResponseBody = responseObj && responseObj.body !== undefined
    ? responseObj.body
    : error && error.body !== undefined
      ? error.body
      : parsedError && parsedError.body !== undefined
        ? parsedError.body
      : undefined;
  const details = cleanObject({
    statusCode: (responseObj && (responseObj.statusCode || responseObj.status)) || undefined,
    xeroCorrelationId:
      responseObj &&
      responseObj.headers &&
      responseObj.headers["xero-correlation-id"],
    responseBody:
      rawResponseBody && String(rawResponseBody).trim()
        ? rawResponseBody
        : undefined,
  });

  res.status(safeStatus).json({
    ok: false,
    error: errorMessage,
    details,
  });
});

app.listen(PORT, () => {
  console.log(`Server listening on http://localhost:${PORT}`);
  console.log(`Xero auth mode: ${AUTH_MODE}`);
  if (AUTH_MODE === "web") {
    console.log(`Xero OAuth callback path: ${process.env.XERO_REDIRECT_URI}`);
  }
  console.log(`Initialize Xero by opening: http://localhost:${PORT}/auth/xero`);
  console.log(`MaintainX webhook endpoint: http://localhost:${PORT}/webhooks/maintainx/work-order-status-change`);
  if (MAINTAINX_API_KEY) {
    console.log(
      `Create MaintainX IN_PROGRESS subscription: POST http://localhost:${PORT}/maintainx/subscriptions/work-order-in-progress`
    );
  }
});
