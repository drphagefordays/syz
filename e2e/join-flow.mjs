// End-to-end check of the invite, approval and removal flow (C-1 step 1, M-6).
//
//   SYZ_URL=http://localhost:8080 node e2e/join-flow.mjs [--cleanup-sql <file>]
//
// A creates a space and two member invites. B joins with the real link and must be able
// to read the space after approval. C joins with a link whose inviter fingerprint was
// altered and must NOT accept the space key (it is signed by a key the link does not
// name). A then removes B and the Space Key must rotate on its own.
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const BASE = process.env.SYZ_URL || "http://localhost:8080";
const BROWSER_PATH = process.env.SYZ_BROWSER_PATH || undefined;
const cleanupIdx = process.argv.indexOf("--cleanup-sql");
const CLEANUP_SQL_PATH = cleanupIdx === -1 ? null : path.resolve(process.argv[cleanupIdx + 1] ?? "");

const createdUserIds = [];
const createdSpaceIds = [];
const httpErrors = [];
const pageErrors = [];

function observe(page, label) {
  page.on("pageerror", (err) => pageErrors.push(`[${label}] ${err.message}`));
  page.on("response", async (res) => {
    const url = res.url();
    const status = res.status();
    if (url.endsWith("/api/v1/auth/register/finish") && status === 200) {
      const body = await res.json().catch(() => null);
      if (body?.user_id) createdUserIds.push(body.user_id);
    }
    if (url.endsWith("/api/v1/spaces") && res.request().method() === "POST" && status === 201) {
      const body = await res.json().catch(() => null);
      if (body?.space_id) createdSpaceIds.push(body.space_id);
    }
    if (status >= 400 && !(url.endsWith("/api/v1/auth/me") && status === 401)) {
      httpErrors.push(`[${label}] ${status} ${res.request().method()} ${url}`);
    }
  });
}

async function newUserPage(browser, label) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 } });
  const page = await ctx.newPage();
  observe(page, label);
  const cdp = await ctx.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      hasPrf: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { ctx, page };
}

async function register(page) {
  await page.click('button:has-text("Create email-free Passkey")');
  await page.waitForSelector("text=Save your 256-bit recovery key", { timeout: 15000 });
  await page.check('input[type="checkbox"]');
  await page.click('button:has-text("Continue to Syz")');
}

async function createInvite(page, label) {
  await page.fill('input[aria-label="Steward invite label"]', label);
  await page.selectOption('select[aria-label="Invited role"]', "member");
  await page.click('button:has-text("Generate link")');
  await page.waitForFunction(
    (prev) => {
      const el = Array.from(document.querySelectorAll("code")).find((c) => c.textContent.includes("/join/"));
      return el && el.textContent.trim() !== prev;
    },
    page.__lastInvite ?? ""
  );
  const url = (await page.locator('code:has-text("/join/")').textContent()).trim();
  page.__lastInvite = url;
  return url;
}

async function joinWith(browser, label, link) {
  const { ctx, page } = await newUserPage(browser, label);
  await page.goto(link, { waitUntil: "networkidle" });
  await register(page);
  await page.waitForSelector('button:has-text("Claim invite")');
  await page.click('button:has-text("Claim invite")');
  await page.waitForSelector("text=Waiting for steward approval");
  return { ctx, page };
}

async function main() {
  const browser = await chromium.launch({
    ...(BROWSER_PATH ? { executablePath: BROWSER_PATH } : {}),
    headless: true,
    args: ["--no-sandbox", "--disable-gpu"],
  });
  try {
    const a = await newUserPage(browser, "A");
    await a.page.goto(BASE, { waitUntil: "networkidle" });
    await register(a.page);
    await a.page.waitForSelector("text=Create a new space");
    await a.page.fill('input[aria-label="Space name"]', "Join Flow Space");
    await a.page.fill('input[aria-label="Space description"]', "Invite anchor check");
    await a.page.fill('input[aria-label="Your pseudonymous alias"]', "Anchor");
    await a.page.click('button:has-text("Create encrypted space")');
    await a.page.waitForSelector("text=Welcome, Anchor", { timeout: 15000 });
    await a.page.keyboard.press("Escape");

    await a.page.click('button[role="tab"]:has-text("Members")');
    await a.page.waitForSelector("text=Create one-time invite");
    const linkB = await createInvite(a.page, "Member B");
    const linkC = await createInvite(a.page, "Member C");
    const linkRe = /\/join\/#[A-Za-z0-9_-]{16,128}\.[A-Za-z0-9_-]{43}$/;
    assert.match(linkB, linkRe, `invite link lacks the inviter fingerprint: ${linkB}`);
    // Same length and alphabet, different fingerprint.
    const tamperedC = linkC.slice(0, -1) + (linkC.endsWith("A") ? "B" : "A");
    console.log("PASS: invite links carry the inviter's signing-key fingerprint");

    const b = await joinWith(browser, "B", linkB);
    const c = await joinWith(browser, "C", tamperedC);

    await a.page.click('button[role="tab"]:has-text("Ready")');
    await a.page.click('button[role="tab"]:has-text("Members")');
    await a.page.waitForSelector("text=Pending approval (2)", { timeout: 15000 });
    const approve = a.page.locator('button:has-text("Approve & wrap keys")');
    await approve.first().click();
    await a.page.waitForSelector("text=Pending approval (1)", { timeout: 15000 });
    await approve.first().click();
    await approve.first().waitFor({ state: "detached", timeout: 15000 });
    console.log("PASS: steward approved both joiners");

    await b.page.click('button:has-text("Refresh")');
    await b.page.waitForSelector("h3:has-text('Join Flow Space')", { timeout: 20000 });
    console.log("PASS: joiner with the real link decrypts the space");

    await c.page.click('button:has-text("Refresh")');
    await c.page.waitForSelector("text=(Missing epoch key)", { timeout: 20000 });
    assert.equal(await c.page.locator("h3:has-text('Join Flow Space')").count(), 0);
    await c.page.click("h3:has-text('(Missing epoch key)')");
    await c.page.waitForSelector("text=inviter's key in your invite link", { timeout: 20000 });
    console.log("PASS: joiner with an altered fingerprint refuses the steward's key");

    // A removes one member; the Space Key must rotate without another click.
    await a.page.click('button[role="tab"]:has-text("Ready")');
    await a.page.click('button[role="tab"]:has-text("Members")');
    await a.page.locator('button:has-text("Remove")').first().click();
    await a.page.locator('[role="dialog"] button:has-text("Remove")').click();
    await a.page.waitForSelector("text=Rotated Space Key to epoch 2", { timeout: 20000 });
    assert.equal(await a.page.locator("text=A member was removed but still holds").count(), 0);
    console.log("PASS: removing a member rotates the Space Key automatically");

    const unexpected = httpErrors.filter((e) => !e.includes("/auth/me"));
    assert.deepEqual(pageErrors, [], `page errors: ${pageErrors.join("\n")}`);
    assert.deepEqual(unexpected, [], `HTTP errors: ${unexpected.join("\n")}`);
    console.log("PASS: no page errors or HTTP >= 400");
    await Promise.all([a.ctx.close(), b.ctx.close(), c.ctx.close()]);
  } finally {
    await browser.close();
    const quote = (ids) => ids.map((id) => `'${id}'`).join(", ");
    console.log(`Synthetic users: ${createdUserIds.join(", ")}`);
    console.log(`Synthetic spaces: ${createdSpaceIds.join(", ")}`);
    if (CLEANUP_SQL_PATH && (createdUserIds.length || createdSpaceIds.length)) {
      const lines = ["BEGIN;"];
      if (createdSpaceIds.length) lines.push(`DELETE FROM spaces WHERE id IN (${quote(createdSpaceIds)});`);
      if (createdUserIds.length) lines.push(`DELETE FROM users WHERE id IN (${quote(createdUserIds)});`);
      lines.push("COMMIT;");
      fs.writeFileSync(CLEANUP_SQL_PATH, `${lines.join("\n")}\n`);
      console.log(`Cleanup SQL written to ${CLEANUP_SQL_PATH}`);
    }
  }
}

main().catch((err) => {
  console.error("FAIL:", err);
  process.exitCode = 1;
});
