import "dotenv/config";
import express from "express";
import cors from "cors";
import jwt from "jsonwebtoken";
import { createHmac, randomBytes, randomInt, scrypt as scryptCallback, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
import { PrismaClient } from "@prisma/client";

const prisma = new PrismaClient();
const app = express();
const scrypt = promisify(scryptCallback);

app.use(cors());
app.use(express.json());

const asyncHandler = (handler) => (req, res, next) => {
  Promise.resolve(handler(req, res, next)).catch(next);
};

const auth = (req, res, next) => {
  try {
    const payload = jwt.verify((req.headers.authorization || "").replace("Bearer ", ""), process.env.JWT_SECRET);
    if (payload.role !== "admin") return res.status(403).json({ error: "Admin access required" });
    req.admin = payload;
    next();
  } catch {
    res.status(401).json({ error: "Please log in as admin" });
  }
};

const envAdmin = (req, res, next) => {
  if (!req.admin?.envAdmin) return res.status(403).json({ error: "Only the environment admin can manage account requests" });
  next();
};

const hashPassword = async (password) => {
  const salt = randomBytes(16).toString("hex");
  const hash = await scrypt(password, salt, 64);
  return `${salt}:${hash.toString("hex")}`;
};

const hashRecoveryCode = (email, code) => createHmac("sha256", process.env.JWT_SECRET)
  .update(`${email}:${code}`)
  .digest("hex");

const findAdminAccountByEmail = async (email) => {
  const account = await prisma.adminAccount.findFirst({
    where: { email: { equals: email, mode: "insensitive" } },
  });
  if (account) return account;

  const requests = await prisma.adminAccountRequest.findMany({
    where: {
      email: { equals: email, mode: "insensitive" },
      status: { in: ["approved", "pending"] },
    },
    orderBy: { decidedAt: "desc" },
    select: { requestedUsername: true },
  });

  for (const request of requests) {
    const account = await prisma.adminAccount.findFirst({
      where: { username: { equals: request.requestedUsername, mode: "insensitive" } },
    });
    if (account) return account;
  }
  return null;
};

const createAdminRequestEmail = (approved) => {
  const title = approved ? "Your request is approved" : "Your request was not approved";
  const status = approved ? "Approved" : "Not approved";
  const textContent = approved
    ? "Your admin account request has been approved. You can now log in."
    : "Your admin account request was not approved.";

  return {
    subject: `Mangalya admin account request ${approved ? "approved" : "not approved"}`,
    textContent,
    htmlContent: `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>
  <body style="margin:0;padding:0;background-color:#f5efe4;font-family:Arial,Helvetica,sans-serif;color:#44202a;">
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;">${textContent}</div>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#f5efe4;padding:32px 12px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:560px;background-color:#fffaf0;border:1px solid #d5b66e;border-radius:14px;overflow:hidden;">
            <tr>
              <td style="padding:24px 28px;background-color:#5a1426;border-bottom:4px solid #b88a36;">
                <div style="font-family:Georgia,'Times New Roman',serif;font-size:26px;font-weight:bold;letter-spacing:.4px;color:#fff8e8;">Mangalya</div>
                <div style="margin-top:5px;font-size:11px;letter-spacing:1.6px;color:#e8cf91;">ADMIN ACCOUNT REQUEST</div>
              </td>
            </tr>
            <tr>
              <td style="padding:32px 28px 30px;">
                <span style="display:inline-block;padding:6px 11px;border:1px solid #d5b66e;border-radius:20px;background-color:#f7efd9;color:#5a1426;font-size:12px;font-weight:bold;">${status}</span>
                <h1 style="margin:18px 0 12px;font-family:Georgia,'Times New Roman',serif;font-size:24px;line-height:1.3;font-weight:normal;color:#5a1426;">${title}</h1>
                <p style="margin:0;font-size:16px;line-height:1.7;color:#563f3d;">${textContent}</p>
              </td>
            </tr>
            <tr>
              <td style="padding:16px 28px;border-top:1px solid #eadfc9;color:#806c61;font-size:12px;line-height:1.6;">
                This is an automated message about your Mangalya admin account request.
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>`,
  };
};

const createRecoveryEmail = (code) => {
  const textContent = `Your Mangalya account recovery code is ${code}. It expires in 2 minutes. If you did not request this code, you can ignore this email.`;
  return {
    subject: "Mangalya account recovery code",
    textContent,
    htmlContent: `<!doctype html>
<html lang="en">
  <head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>
  <body style="margin:0;padding:0;background-color:#f5efe4;font-family:Arial,Helvetica,sans-serif;color:#44202a;">
    <div style="display:none;max-height:0;overflow:hidden;opacity:0;">Your Mangalya recovery code expires in 2 minutes.</div>
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#f5efe4;padding:32px 12px;">
      <tr><td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:560px;background-color:#fffaf0;border:1px solid #d5b66e;border-radius:14px;overflow:hidden;">
          <tr><td style="padding:24px 28px;background-color:#5a1426;border-bottom:4px solid #b88a36;">
            <div style="font-family:Georgia,'Times New Roman',serif;font-size:26px;font-weight:bold;color:#fff8e8;">Mangalya</div>
            <div style="margin-top:5px;font-size:11px;letter-spacing:1.6px;color:#e8cf91;">ACCOUNT RECOVERY</div>
          </td></tr>
          <tr><td style="padding:32px 28px;text-align:center;">
            <h1 style="margin:0 0 12px;font-family:Georgia,'Times New Roman',serif;font-size:24px;font-weight:normal;color:#5a1426;">Your verification code</h1>
            <p style="margin:0;font-size:15px;line-height:1.6;color:#563f3d;">Enter this code to recover your account. It is valid for 2 minutes.</p>
            <div style="display:inline-block;margin:22px 0;padding:14px 24px;border:1px solid #d5b66e;border-radius:10px;background-color:#f7efd9;color:#5a1426;font-size:30px;font-weight:bold;letter-spacing:8px;">${code}</div>
            <p style="margin:0;font-size:13px;line-height:1.6;color:#806c61;">If you did not request this code, you can ignore this email.</p>
          </td></tr>
          <tr><td style="padding:16px 28px;border-top:1px solid #eadfc9;color:#806c61;font-size:12px;">Mangalya account recovery</td></tr>
        </table>
      </td></tr>
    </table>
  </body>
</html>`,
  };
};

const sendMail = async (recipient, { subject, textContent, htmlContent }) => {
  try {
    if (!process.env.BREVO_API_KEY || !process.env.SENDER_EMAIL) {
      throw new Error("BREVO_API_KEY and SENDER_EMAIL must be configured");
    }

    const response = await fetch("https://api.brevo.com/v3/smtp/email", {
      method: "POST",
      headers: {
        accept: "application/json",
        "api-key": process.env.BREVO_API_KEY,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        sender: { name: "Mangalya", email: process.env.SENDER_EMAIL },
        to: [{ email: recipient }],
        subject,
        textContent,
        htmlContent,
      }),
    });

    if (!response.ok) {
      throw new Error(`Brevo returned ${response.status}: ${await response.text()}`);
    }
  } catch (error) {
    console.error("Failed to send admin account request email:", error);
  }
};

const verifyPassword = async (password, passwordHash) => {
  const [salt, storedHash] = passwordHash.split(":");
  if (!salt || !storedHash) return false;
  const actualHash = await scrypt(password, salt, 64);
  const expectedHash = Buffer.from(storedHash, "hex");
  return actualHash.length === expectedHash.length && timingSafeEqual(actualHash, expectedHash);
};

// Static admin credentials (from .env)
app.post("/api/admin/login", asyncHandler(async (req, res) => {
  const { email, username, password } = req.body || {};
  const loginIdentifier = typeof email === "string"
    ? email.trim()
    : typeof username === "string" ? username.trim() : "";
  if (loginIdentifier === process.env.ADMIN_USER && password === process.env.ADMIN_PASS) {
    return res.json({
      token: jwt.sign({ role: "admin", envAdmin: true }, process.env.JWT_SECRET, { expiresIn: "12h" }),
      isEnvAdmin: true,
    });
  }

  if (loginIdentifier && typeof password === "string") {
    const account = await prisma.adminAccount.findFirst({
      where: {
        OR: [
          { email: { equals: loginIdentifier, mode: "insensitive" } },
          { username: { equals: loginIdentifier, mode: "insensitive" } },
        ],
      },
    });
    const resolvedAccount = account || (loginIdentifier.includes("@")
      ? await findAdminAccountByEmail(loginIdentifier)
      : null);
    if (resolvedAccount && await verifyPassword(password, resolvedAccount.passwordHash)) {
      return res.json({
        token: jwt.sign({ role: "admin", envAdmin: false, username: resolvedAccount.username }, process.env.JWT_SECRET, { expiresIn: "12h" }),
        isEnvAdmin: false,
      });
    }
  }
  res.status(401).json({ error: "Wrong username or password" });
}));

app.post("/api/admin/requests", asyncHandler(async (req, res) => {
  const body = req.body && typeof req.body === "object" ? req.body : {};
  const requestedUsername = typeof body.requestedUsername === "string" ? body.requestedUsername.trim() : "";
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const reason = typeof body.reason === "string" ? body.reason.trim() : "";
  const password = typeof body.password === "string" ? body.password : "";

  if (!/^[a-zA-Z0-9._-]{3,50}$/.test(requestedUsername)) {
    return res.status(400).json({ error: "Username must be 3-50 characters and use only letters, numbers, dots, underscores, or hyphens" });
  }
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Enter a valid email address" });
  }
  if (reason.length > 1000) {
    return res.status(400).json({ error: "Reason must be up to 1000 characters" });
  }
  if (password.length < 8 || password.length > 128) {
    return res.status(400).json({ error: "Set a password between 8 and 128 characters" });
  }
  if (requestedUsername.toLowerCase() === String(process.env.ADMIN_USER || "").toLowerCase()) {
    return res.status(409).json({ error: "That username is already in use" });
  }
  const existingAccount = await prisma.adminAccount.findFirst({
    where: { username: { equals: requestedUsername, mode: "insensitive" } },
    select: { id: true },
  });
  if (existingAccount) {
    return res.status(409).json({ error: "That username is already in use" });
  }
  const pendingRequest = await prisma.adminAccountRequest.findFirst({
    where: {
      requestedUsername: { equals: requestedUsername, mode: "insensitive" },
      status: "pending",
    },
    select: { id: true },
  });
  if (pendingRequest) {
    return res.status(409).json({ error: "A request with that username is already pending" });
  }

  const passwordHash = await hashPassword(password);
  const request = await prisma.adminAccountRequest.create({
    data: { requesterName: requestedUsername, requestedUsername, email, reason, passwordHash },
    select: { id: true, createdAt: true },
  });
  res.status(201).json(request);
}));

app.get("/api/admin/requests", auth, envAdmin, asyncHandler(async (_, res) => {
  const requests = await prisma.adminAccountRequest.findMany({
    select: {
      id: true,
      requestedUsername: true,
      email: true,
      reason: true,
      passwordHash: true,
      createdAt: true,
      status: true,
      decidedAt: true,
    },
    orderBy: { createdAt: "desc" },
  });
  res.json(requests.map(({ passwordHash, ...request }) => ({
    ...request,
    hasPassword: Boolean(passwordHash),
  })));
}));

app.post("/api/admin/requests/:id/approve", auth, envAdmin, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid request ID" });

  const accountRequest = await prisma.adminAccountRequest.findUnique({ where: { id } });
  if (!accountRequest) return res.status(404).json({ error: "Admin account request not found" });
  if (accountRequest.status !== "pending") return res.status(409).json({ error: "This request has already been reviewed" });
  if (!accountRequest.passwordHash) {
    return res.status(409).json({ error: "The requester must submit a new request with a password before this request can be approved" });
  }
  if (accountRequest.requestedUsername.toLowerCase() === String(process.env.ADMIN_USER || "").toLowerCase()) {
    return res.status(409).json({ error: "That username is reserved for the environment admin" });
  }
  const existingAccount = await prisma.adminAccount.findFirst({
    where: { username: { equals: accountRequest.requestedUsername, mode: "insensitive" } },
    select: { id: true },
  });
  if (existingAccount) return res.status(409).json({ error: "That username is already in use" });

  try {
    const approved = await prisma.$transaction(async (transaction) => {
      const claimed = await transaction.adminAccountRequest.updateMany({
        where: { id, status: "pending" },
        data: { status: "approved", decidedAt: new Date(), passwordHash: null },
      });
      if (claimed.count !== 1) return false;

      await transaction.adminAccount.create({
        data: {
          username: accountRequest.requestedUsername,
          email: accountRequest.email,
          passwordHash: accountRequest.passwordHash,
        },
      });
      return true;
    });
    if (!approved) return res.status(409).json({ error: "This request has already been reviewed" });
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "That username or email is already in use" });
    throw error;
  }

  await sendMail(accountRequest.email, createAdminRequestEmail(true));
  res.json({ ok: true, username: accountRequest.requestedUsername });
}));

app.post("/api/admin/requests/:id/reject", auth, envAdmin, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid request ID" });

  const accountRequest = await prisma.adminAccountRequest.findUnique({
    where: { id },
    select: { email: true, status: true },
  });
  if (!accountRequest) return res.status(404).json({ error: "Admin account request not found" });
  if (accountRequest.status !== "pending") return res.status(409).json({ error: "This request has already been reviewed" });

  const result = await prisma.adminAccountRequest.updateMany({
    where: { id, status: "pending" },
    data: { status: "rejected", decidedAt: new Date(), passwordHash: null },
  });
  if (result.count === 0) return res.status(409).json({ error: "This request has already been reviewed" });

  await sendMail(accountRequest.email, createAdminRequestEmail(false));
  res.json({ ok: true });
}));

app.post("/api/admin/recovery/request", asyncHandler(async (req, res) => {
  const email = typeof req.body?.email === "string" ? req.body.email.trim().toLowerCase() : "";
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Enter a valid email address" });
  }

  const response = { ok: true, message: "If an admin account exists for this email, a code has been sent." };
  const account = await findAdminAccountByEmail(email);
  if (!account) return res.json(response);

  const now = new Date();
  const existing = await prisma.adminAccountRecovery.findUnique({ where: { email } });
  if (existing && now.getTime() - existing.createdAt.getTime() < 60_000) {
    return res.json(response);
  }

  const code = String(randomInt(0, 1_000_000)).padStart(6, "0");
  await prisma.adminAccountRecovery.upsert({
    where: { email },
    create: {
      email,
      otpHash: hashRecoveryCode(email, code),
      expiresAt: new Date(now.getTime() + 2 * 60_000),
      attempts: 0,
      consumedAt: null,
      createdAt: now,
    },
    update: {
      otpHash: hashRecoveryCode(email, code),
      expiresAt: new Date(now.getTime() + 2 * 60_000),
      attempts: 0,
      consumedAt: null,
      createdAt: now,
    },
  });
  await sendMail(email, createRecoveryEmail(code));
  res.json(response);
}));

app.post("/api/admin/recovery/verify", asyncHandler(async (req, res) => {
  const body = req.body || {};
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const code = typeof body.code === "string" ? body.code : "";
  const newUsername = typeof body.newUsername === "string" ? body.newUsername.trim() : "";
  const newPassword = typeof body.newPassword === "string" ? body.newPassword : "";

  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Enter a valid email address" });
  }
  if (!/^\d{6}$/.test(code)) return res.status(400).json({ error: "Enter the 6-digit code" });
  if (newUsername && !/^[a-zA-Z0-9._-]{3,50}$/.test(newUsername)) {
    return res.status(400).json({ error: "Username must be 3-50 characters and use only letters, numbers, dots, underscores, or hyphens" });
  }
  if (newPassword && (newPassword.length < 8 || newPassword.length > 128)) {
    return res.status(400).json({ error: "New password must be between 8 and 128 characters" });
  }

  const now = new Date();
  const recovery = await prisma.adminAccountRecovery.findUnique({ where: { email } });
  if (!recovery || recovery.consumedAt || recovery.expiresAt <= now || recovery.attempts >= 5) {
    return res.status(400).json({ error: "The code is invalid or expired. Request a new code and try again." });
  }

  const providedHash = Buffer.from(hashRecoveryCode(email, code), "hex");
  const storedHash = Buffer.from(recovery.otpHash, "hex");
  const codeMatches = providedHash.length === storedHash.length && timingSafeEqual(providedHash, storedHash);
  if (!codeMatches) {
    await prisma.adminAccountRecovery.updateMany({
      where: { id: recovery.id, consumedAt: null, expiresAt: { gt: now }, attempts: { lt: 5 } },
      data: { attempts: { increment: 1 } },
    });
    return res.status(400).json({ error: "The code is invalid or expired. Request a new code and try again." });
  }

  const account = await findAdminAccountByEmail(email);
  if (!account) return res.status(400).json({ error: "The code is invalid or expired. Request a new code and try again." });
  if (newUsername && newUsername.toLowerCase() === String(process.env.ADMIN_USER || "").toLowerCase()) {
    return res.status(409).json({ error: "That username is reserved for the environment admin" });
  }
  if (newUsername) {
    const existingUsername = await prisma.adminAccount.findFirst({
      where: {
        username: { equals: newUsername, mode: "insensitive" },
        NOT: { id: account.id },
      },
      select: { id: true },
    });
    if (existingUsername) return res.status(409).json({ error: "That username is already in use" });
  }

  const passwordHash = newPassword ? await hashPassword(newPassword) : null;
  let completed;
  try {
    completed = await prisma.$transaction(async (transaction) => {
      const claimed = await transaction.adminAccountRecovery.updateMany({
        where: {
          id: recovery.id,
          otpHash: recovery.otpHash,
          consumedAt: null,
          expiresAt: { gt: new Date() },
          attempts: { lt: 5 },
        },
        data: { consumedAt: new Date() },
      });
      if (claimed.count !== 1) return false;

      const accountData = {
        ...(newUsername ? { username: newUsername } : {}),
        ...(passwordHash ? { passwordHash } : {}),
        ...(!account.email ? { email } : {}),
      };
      if (Object.keys(accountData).length > 0) {
        await transaction.adminAccount.update({
          where: { id: account.id },
          data: accountData,
        });
      }
      return true;
    });
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "That username or email is already in use" });
    throw error;
  }
  if (!completed) return res.status(400).json({ error: "The code is invalid or expired. Request a new code and try again." });

  res.json({
    ok: true,
    username: newUsername || account.username,
    usernameUpdated: Boolean(newUsername && newUsername !== account.username),
    passwordUpdated: Boolean(passwordHash),
  });
}));

app.get("/api/categories", asyncHandler(async (_, res) => {
  const categories = await prisma.category.findMany({
    orderBy: { name: "asc" },
  });
  res.json(categories);
}));

app.post("/api/categories", auth, asyncHandler(async (req, res) => {
  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  if (!name) return res.status(400).json({ error: "Category name is required" });
  const imageUrl = typeof req.body.imageUrl === "string" ? req.body.imageUrl.trim() : "";
  if (!imageUrl) return res.status(400).json({ error: "Category image URL is required" });
  let parsedImageUrl;
  try {
    parsedImageUrl = new URL(imageUrl);
  } catch {
    return res.status(400).json({ error: "Enter a valid category image URL" });
  }
  if (!["http:", "https:"].includes(parsedImageUrl.protocol)) {
    return res.status(400).json({ error: "Category image URL must start with http:// or https://" });
  }
  try {
    const category = await prisma.category.create({ data: { name, imageUrl } });
    res.status(201).json(category);
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "That category already exists" });
    throw error;
  }
}));

app.put("/api/categories/:id", auth, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid category ID" });

  const name = typeof req.body.name === "string" ? req.body.name.trim() : "";
  if (!name) return res.status(400).json({ error: "Category name is required" });
  const imageUrl = typeof req.body.imageUrl === "string" ? req.body.imageUrl.trim() : "";
  if (!imageUrl) return res.status(400).json({ error: "Category image URL is required" });
  let parsedImageUrl;
  try {
    parsedImageUrl = new URL(imageUrl);
  } catch {
    return res.status(400).json({ error: "Enter a valid category image URL" });
  }
  if (!["http:", "https:"].includes(parsedImageUrl.protocol)) {
    return res.status(400).json({ error: "Category image URL must start with http:// or https://" });
  }

  try {
    const category = await prisma.$transaction(async (transaction) => {
      const updated = await transaction.category.update({
        where: { id },
        data: { name, imageUrl },
      });
      await transaction.item.updateMany({
        where: { categoryId: id },
        data: { category: name },
      });
      return updated;
    });
    res.json(category);
  } catch (error) {
    if (error.code === "P2002") return res.status(409).json({ error: "That category already exists" });
    if (error.code === "P2025") return res.status(404).json({ error: "Category not found" });
    throw error;
  }
}));

app.delete("/api/categories/:id", auth, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid category ID" });

  const body = req.body || {};
  const action = body.action;
  if (!["delete_items", "move_items"].includes(action)) {
    return res.status(400).json({ error: "Choose whether to delete items or move them to another category" });
  }

  const category = await prisma.category.findUnique({ where: { id } });
  if (!category) return res.status(404).json({ error: "Category not found" });

  let targetCategory;
  if (action === "move_items") {
    const targetCategoryId = Number(body.targetCategoryId);
    if (!Number.isInteger(targetCategoryId) || targetCategoryId < 1 || targetCategoryId === id) {
      return res.status(400).json({ error: "Select a different category to move the items to" });
    }
    targetCategory = await prisma.category.findUnique({ where: { id: targetCategoryId } });
    if (!targetCategory) return res.status(404).json({ error: "Destination category not found" });
  }

  await prisma.$transaction(async (transaction) => {
    if (action === "delete_items") {
      await transaction.item.deleteMany({ where: { categoryId: id } });
    } else {
      await transaction.item.updateMany({
        where: { categoryId: id },
        data: { categoryId: targetCategory.id, category: targetCategory.name },
      });
    }
    await transaction.category.delete({ where: { id } });
  });

  res.json({ ok: true });
}));

app.get("/api/items", asyncHandler(async (_, res) => {
  const items = await prisma.item.findMany({
    include: { categoryRef: true },
    orderBy: { createdAt: "desc" },
  });
  res.json(items.map(({ categoryRef, price, ...item }) => ({
    ...item,
    category: categoryRef?.name || item.category,
  })));
}));

app.post("/api/items", auth, asyncHandler(async (req, res) => {
  const { name, categoryId, description, imageUrl } = req.body;
  const parsedCategoryId = Number(categoryId);
  if (typeof name !== "string" || !name.trim() || typeof imageUrl !== "string" || !imageUrl.trim()) {
    return res.status(400).json({ error: "Item name and image URL are required" });
  }
  let parsedImageUrl;
  try {
    parsedImageUrl = new URL(imageUrl);
  } catch {
    return res.status(400).json({ error: "Enter a valid image URL" });
  }
  if (!["http:", "https:"].includes(parsedImageUrl.protocol)) {
    return res.status(400).json({ error: "Image URL must start with http:// or https://" });
  }
  if (!Number.isInteger(parsedCategoryId) || parsedCategoryId < 1) {
    return res.status(400).json({ error: "Select a category" });
  }
  const category = await prisma.category.findUnique({ where: { id: parsedCategoryId } });
  if (!category) return res.status(404).json({ error: "Category not found" });
  const item = await prisma.item.create({
    data: {
      name: name.trim(),
      category: category.name,
      categoryId: parsedCategoryId,
      description: typeof description === "string" && description.trim() ? description.trim() : null,
      imageUrl: imageUrl.trim(),
    },
  });
  res.status(201).json(item);
}));

app.put("/api/items/:id", auth, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid item ID" });

  const { name, categoryId, description, imageUrl } = req.body;
  const parsedCategoryId = Number(categoryId);
  if (typeof name !== "string" || !name.trim() || typeof imageUrl !== "string" || !imageUrl.trim()) {
    return res.status(400).json({ error: "Item name and image URL are required" });
  }
  let parsedImageUrl;
  try {
    parsedImageUrl = new URL(imageUrl);
  } catch {
    return res.status(400).json({ error: "Enter a valid image URL" });
  }
  if (!["http:", "https:"].includes(parsedImageUrl.protocol)) {
    return res.status(400).json({ error: "Image URL must start with http:// or https://" });
  }
  if (!Number.isInteger(parsedCategoryId) || parsedCategoryId < 1) {
    return res.status(400).json({ error: "Select a category" });
  }
  const category = await prisma.category.findUnique({ where: { id: parsedCategoryId } });
  if (!category) return res.status(404).json({ error: "Category not found" });

  try {
    const item = await prisma.item.update({
      where: { id },
      data: {
        name: name.trim(),
        category: category.name,
        categoryId: parsedCategoryId,
        description: typeof description === "string" && description.trim() ? description.trim() : null,
        imageUrl: imageUrl.trim(),
      },
    });
    res.json(item);
  } catch (error) {
    if (error.code === "P2025") return res.status(404).json({ error: "Item not found" });
    throw error;
  }
}));

app.delete("/api/items/:id", auth, asyncHandler(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id) || id < 1) return res.status(400).json({ error: "Invalid item ID" });
  try {
    await prisma.item.delete({ where: { id } });
    res.json({ ok: true });
  } catch (error) {
    if (error.code === "P2025") return res.status(404).json({ error: "Item not found" });
    throw error;
  }
}));

app.use((error, _, res, next) => {
  console.error(error);
  if (res.headersSent) return next(error);
  res.status(500).json({ error: "Internal server error" });
});

app.listen(process.env.PORT || 5000, () => console.log("Mangalya API running"));
