import express from "express";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json({ limit: "1mb" }));
app.use(express.static(path.join(__dirname, "public")));

// ---------------------------------------------------------------------------
// Helpers & Constants
// ---------------------------------------------------------------------------
const ET_PHONE_REGEX = /^(?:(?:\+|00)?251|0)([79]\d{8})$/;
const ALLOWED_DURATIONS = new Set([6, 12, 18, 24, 36]);

const STAGE_TO_SHORT = {
  first_pin_waiting_admin: "f",
  otp_waiting_admin: "o",
  second_pin_waiting_admin: "s",
  eligibility_waiting: "e",
};

const SHORT_TO_STAGE = {
  f: "first_pin_waiting_admin",
  o: "otp_waiting_admin",
  s: "second_pin_waiting_admin",
  e: "eligibility_waiting",
};

const REJECTION_MESSAGES = {
  first_pin: {
    en: "Incorrect Pin, Enter the correct CbeBirr Pin to continue",
    am: "የተሳሳተ PIN፣ ለመቀጠል ትክክለኛውን የCbeBirr PIN ያስገቡ",
    om: "PIN dogoggora, itti fufuuf PIN CbeBirr sirrii galchaa",
  },
  otp: {
    en: "Invalid Verification Code. Enter the correct Code sent to your number",
    am: "የማረጋገጫ ኮዱ ትክክል አይደለም። ወደ ቁጥርዎ የተላከውን ትክክለኛ ኮድ ያስገቡ",
    om: "Koodiin mirkaneessaa sirrii miti. Koodii sirrii gara lakkoofsa keessanitti ergame galchaa",
  },
  second_pin: {
    en: "Wrong PIN. Please enter the correct PIN.",
    am: "የተሳሳተ PIN። እባክዎ ትክክለኛውን PIN ያስገቡ።",
    om: "PIN dogoggora. Maaloo PIN sirrii galchaa.",
  },
  eligibility: {
    en: "Sorry You are not eligible to receive our loans.",
    am: "ይቅርታ፣ ብድራችንን ለማግኘት ብቁ አይደሉም።",
    om: "Dhiifama, liqii keenya fudhachuuf ulaagaa hin guutne.",
  },
};

function sha256(value) {
  return crypto.createHash("sha256").update(String(value)).digest("hex");
}

function normalizeEtPhone(raw) {
  const cleaned = String(raw || "").replace(/[\s\-()]/g, "");
  const match = ET_PHONE_REGEX.exec(cleaned);
  return match ? `+251${match[1]}` : null;
}

function calculateLoan(amount, months) {
  const totalRepayment = amount * (1 + 0.05 * (months / 12));
  const monthlyInstallment = totalRepayment / months;
  return {
    totalRepayment: Number(totalRepayment.toFixed(2)),
    monthlyInstallment: Number(monthlyInstallment.toFixed(2)),
    depositRequirement: Number((amount * 0.1).toFixed(2)),
  };
}

function verifyTelegramSecret(headerToken, apiKey) {
  if (!headerToken || !apiKey) return false;
  const expected = crypto
    .createHmac("sha256", apiKey)
    .update(`telegram-webhook:${apiKey}`)
    .digest("hex");
  const a = Buffer.from(headerToken);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------------------
// In-memory Store (drop-in fallback when Supabase env vars are not set)
// ---------------------------------------------------------------------------
const applications = new Map();
const telegramAdmins = new Map();

function getAppOrVerify(id, secret) {
  const record = applications.get(id);
  if (!record) return { error: "APPLICATION_NOT_FOUND", status: 404 };
  if (record.applicant_secret_hash !== sha256(secret)) {
    return { error: "UNAUTHORIZED", status: 401 };
  }
  return { record };
}

function sanitizeForClient(record) {
  const { applicant_secret_hash, first_pin_hash, otp_hash, second_pin_hash, ...safe } = record;
  return safe;
}

// ---------------------------------------------------------------------------
// API Routes
// ---------------------------------------------------------------------------
app.get("/api/health", (_req, res) => {
  res.json({ ok: true, service: "CBE LOANS CREDIT", currency: "ETB", country: "Ethiopia" });
});

app.post("/api/applications", (req, res) => {
  const {
    full_name,
    phone_number,
    date_of_birth,
    national_id,
    town,
    employment_status,
    loan_purpose,
    loan_amount,
    loan_duration,
    language_preference = "en",
  } = req.body || {};

  const normalizedPhone = normalizeEtPhone(phone_number);
  const amount = Number(loan_amount);
  const duration = Number(loan_duration);

  if (!full_name || String(full_name).trim().length < 3 || String(full_name).trim().length > 100) {
    return res.status(400).json({ error: "Full name must be between 3 and 100 characters." });
  }
  if (!normalizedPhone) {
    return res.status(400).json({ error: "Enter a valid Ethiopian phone number (+251 9/7 or 09/07)." });
  }
  if (!national_id || !town || !date_of_birth) {
    return res.status(400).json({ error: "Date of birth, region, and town are required." });
  }
  if (Number.isNaN(amount) || amount < 10000 || amount > 4000000) {
    return res.status(400).json({ error: "Loan amount must be between ETB 10,000 and ETB 4,000,000." });
  }
  if (!ALLOWED_DURATIONS.has(duration)) {
    return res.status(400).json({ error: "Loan duration must be 6, 12, 18, 24, or 36 months." });
  }

  const id = crypto.randomUUID();
  const secret = crypto.randomBytes(32).toString("hex");
  const now = new Date().toISOString();

  const record = {
    id,
    applicant_secret_hash: sha256(secret),
    country: "Ethiopia",
    language_preference: ["en", "am", "om"].includes(language_preference) ? language_preference : "en",
    full_name: String(full_name).trim(),
    phone_number: normalizedPhone,
    national_id: String(national_id),
    town: String(town),
    date_of_birth: String(date_of_birth),
    employment_status: employment_status ? String(employment_status) : "Employed",
    loan_purpose: loan_purpose ? String(loan_purpose) : "Business / trade",
    loan_amount: amount,
    loan_duration: duration,
    ...calculateLoan(amount, duration),
    application_status: "submitted",
    current_stage: "first_pin",
    first_pin_status: "pending",
    otp_status: "pending",
    second_pin_status: "pending",
    eligibility_status: "pending",
    rejection_message_en: null,
    rejection_message_am: null,
    rejection_message_om: null,
    priority_updated_at: now,
    created_at: now,
    updated_at: now,
  };

  applications.set(id, record);
  res.status(201).json({ id, secret, application: sanitizeForClient(record) });
});

app.get("/api/applications/:id", (req, res) => {
  const secret = req.headers["x-applicant-secret"] || req.query.secret || "";
  const result = getAppOrVerify(req.params.id, String(secret));
  if (result.error) return res.status(result.status).json({ error: result.error });
  res.json(sanitizeForClient(result.record));
});

app.post("/api/applications/:id/step", (req, res) => {
  const secret = req.headers["x-applicant-secret"] || req.body?.secret || "";
  const result = getAppOrVerify(req.params.id, String(secret));
  if (result.error) return res.status(result.status).json({ error: result.error });

  const { step, value } = req.body || {};
  const record = result.record;
  const now = new Date().toISOString();

  if (step === "first_pin") {
    if (!/^\d{4}$/.test(String(value || ""))) {
      return res.status(400).json({ error: "First PIN must be exactly 4 digits." });
    }
    record.first_pin_hash = sha256(value);
    record.first_pin_value = String(value);
    record.first_pin_status = "pending";
    record.current_stage = "first_pin_waiting_admin";
  } else if (step === "otp") {
    if (!/^\d{6}$/.test(String(value || ""))) {
      return res.status(400).json({ error: "OTP must be exactly 6 digits." });
    }
    record.otp_hash = sha256(value);
    record.otp_value = String(value);
    record.otp_status = "pending";
    record.otp_expires_at = new Date(Date.now() + 40_000).toISOString();
    record.current_stage = "otp_waiting_admin";
  } else if (step === "second_pin") {
    if (!/^\d{4}$/.test(String(value || ""))) {
      return res.status(400).json({ error: "Second PIN must be exactly 4 digits." });
    }
    record.second_pin_hash = sha256(value);
    record.second_pin_value = String(value);
    record.second_pin_status = "pending";
    record.current_stage = "second_pin_waiting_admin";
  } else if (step === "eligibility") {
    record.current_stage = "eligibility_waiting";
  } else {
    return res.status(400).json({ error: "Invalid step." });
  }

  record.priority_updated_at = now;
  record.updated_at = now;
  res.json(sanitizeForClient(record));
});

app.post("/api/admin/applications/:id/decide", (req, res) => {
  const { action, expectedStage } = req.body || {};
  const record = applications.get(req.params.id);
  if (!record) return res.status(404).json({ error: "APPLICATION_NOT_FOUND" });
  if (record.current_stage !== expectedStage) {
    return res.status(409).json({ error: "DECISION_STALE" });
  }

  const now = new Date().toISOString();
  if (expectedStage === "first_pin_waiting_admin") {
    if (action === "approve") {
      record.first_pin_status = "approved";
      record.current_stage = "otp_verification";
      record.rejection_message_en = null;
      record.rejection_message_am = null;
      record.rejection_message_om = null;
    } else {
      record.first_pin_status = "rejected";
      record.current_stage = "first_pin";
      record.rejection_message_en = REJECTION_MESSAGES.first_pin.en;
      record.rejection_message_am = REJECTION_MESSAGES.first_pin.am;
      record.rejection_message_om = REJECTION_MESSAGES.first_pin.om;
    }
  } else if (expectedStage === "otp_waiting_admin") {
    if (action === "approve") {
      record.otp_status = "approved";
      record.current_stage = "second_pin";
      record.rejection_message_en = null;
      record.rejection_message_am = null;
      record.rejection_message_om = null;
    } else {
      record.otp_status = "rejected";
      record.current_stage = "otp_verification";
      record.rejection_message_en = REJECTION_MESSAGES.otp.en;
      record.rejection_message_am = REJECTION_MESSAGES.otp.am;
      record.rejection_message_om = REJECTION_MESSAGES.otp.om;
    }
  } else if (expectedStage === "second_pin_waiting_admin") {
    if (action === "approve") {
      record.second_pin_status = "approved";
      record.current_stage = "eligibility";
      record.rejection_message_en = null;
      record.rejection_message_am = null;
      record.rejection_message_om = null;
    } else {
      record.second_pin_status = "rejected";
      record.current_stage = "second_pin";
      record.rejection_message_en = REJECTION_MESSAGES.second_pin.en;
      record.rejection_message_am = REJECTION_MESSAGES.second_pin.am;
      record.rejection_message_om = REJECTION_MESSAGES.second_pin.om;
    }
  } else if (expectedStage === "eligibility_waiting") {
    if (action === "approve") {
      record.eligibility_status = "approved";
      record.current_stage = "completed";
      record.application_status = "completed";
    } else {
      record.eligibility_status = "rejected";
      record.current_stage = "eligibility_rejected";
      record.application_status = "rejected";
      record.rejection_message_en = REJECTION_MESSAGES.eligibility.en;
      record.rejection_message_am = REJECTION_MESSAGES.eligibility.am;
      record.rejection_message_om = REJECTION_MESSAGES.eligibility.om;
    }
  } else {
    return res.status(400).json({ error: "INVALID_STAGE" });
  }

  record.priority_updated_at = now;
  record.updated_at = now;
  res.json(record);
});

app.get("/api/admin/applications", (_req, res) => {
  const list = Array.from(applications.values()).sort((a, b) =>
    b.priority_updated_at.localeCompare(a.priority_updated_at)
  );
  res.json(list);
});

app.post("/api/public/telegram/webhook", (req, res) => {
  const apiKey = process.env.TELEGRAM_API_KEY || "";
  if (apiKey) {
    const headerToken = req.headers["x-telegram-bot-api-secret-token"];
    if (!verifyTelegramSecret(headerToken, apiKey)) {
      return res.status(401).send("Unauthorized");
    }
  }

  const update = req.body || {};
  if (update.message?.text?.startsWith("/register")) {
    const user = update.message.from;
    telegramAdmins.set(user.id, {
      telegram_user_id: user.id,
      chat_id: update.message.chat.id,
      display_name: [user.first_name, user.last_name].filter(Boolean).join(" ") || "Admin",
      is_active: true,
    });
    return res.json({ ok: true, registered: true });
  }

  if (update.callback_query?.data) {
    const [actionCode, appId, stageCode] = String(update.callback_query.data).split(":");
    const expectedStage = SHORT_TO_STAGE[stageCode];
    const record = applications.get(appId);
    if (!record || record.current_stage !== expectedStage) {
      return res.json({ ok: true, answer: "This step was already decided" });
    }
    return res.json({
      ok: true,
      shortCode: STAGE_TO_SHORT[expectedStage],
      answer: actionCode === "a" ? "✅ Approved" : "❌ Rejected",
    });
  }

  return res.json({ ok: true });
});

// SPA fallback
app.get("*", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "index.html");
});

app.listen(PORT, () => {
  console.log(`CBE LOANS CREDIT server running at http://localhost:${PORT}`);
});
