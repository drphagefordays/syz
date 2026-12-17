import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { chromium } from "playwright-core";

const BASE = process.env.SYZ_URL || "http://localhost:8080";
const BROWSER_PATH = process.env.SYZ_BROWSER_PATH || undefined;
const OUT_DIR = path.resolve(process.env.SYZ_OUT_DIR || "test-results/audit-ux");

function parseCleanupSqlArg(argv) {
  const idx = argv.indexOf("--cleanup-sql");
  if (idx === -1) return null;
  const target = argv[idx + 1];
  if (!target || target.startsWith("--")) {
    throw new Error("--cleanup-sql requires an output file path");
  }
  return path.resolve(target);
}

const CLEANUP_SQL_PATH = parseCleanupSqlArg(process.argv.slice(2));

const createdUserIds = [];
const createdSpaceIds = [];

function attachObservers(page, label, state) {
  page.addInitScript(() => {
    window.__cspViolations = [];
    document.addEventListener("securitypolicyviolation", (e) => {
      window.__cspViolations.push({
        directive: e.violatedDirective,
        blockedURI: e.blockedURI,
        sourceFile: e.sourceFile,
      });
    });
  });
  page.on("console", (msg) => {
    const type = msg.type();
    const text = msg.text();
    if (type === "error") {
      if (state.allowAuthMe401 && text.includes("401")) return;
      if (state.allowOfflineErrors && (text.includes("ERR_INTERNET_DISCONNECTED") || text.includes("Failed to load resource") || text.includes("Failed to fetch"))) return;
      state.consoleErrors.push(`[${label}] ${text}`);
    } else if (type === "warning" && !text.includes("DevTools")) {
      state.consoleWarnings.push(`[${label}] ${text}`);
    }
  });
  page.on("pageerror", (err) => {
    if (state.allowOfflineErrors && String(err).includes("fetch")) return;
    state.pageErrors.push(`[${label}] ${err.message}`);
  });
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
    if (status >= 400) {
      if (url.endsWith("/api/v1/auth/me") && status === 401 && state.allowAuthMe401) return;
      const body = await res.text().catch(() => "");
      state.httpErrors.push(`[${label}] ${status} ${res.request().method()} ${url} :: ${body.slice(0, 200)}`);
    }
  });
}

async function addVirtualAuth(page, { hasPrf }) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      hasPrf,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const browser = await chromium.launch({
    ...(BROWSER_PATH ? { executablePath: BROWSER_PATH } : {}),
    headless: true,
    args: ["--no-sandbox", "--disable-gpu"],
  });

  const state = {
    allowAuthMe401: true,
    allowOfflineErrors: false,
    consoleErrors: [],
    consoleWarnings: [],
    pageErrors: [],
    httpErrors: [],
    checks: [],
  };
  const pass = (name) => {
    state.checks.push(name);
    console.log(`PASS: ${name}`);
  };

  try {
    const ctxA = await browser.newContext({
      viewport: { width: 1280, height: 860 },
      permissions: ["clipboard-read", "clipboard-write"],
      colorScheme: "dark",
    });
    const pageA = await ctxA.newPage();
    attachObservers(pageA, "A", state);
    await addVirtualAuth(pageA, { hasPrf: true });

    // 1. Auth screen + passphrase counter + confirm validation + Download .txt
    await pageA.goto(BASE, { waitUntil: "networkidle" });
    await pageA.waitForSelector('text=Create email-free Passkey');
    await pageA.fill("#opt-pw", "short");
    await pageA.waitForSelector('text=5 / 12 characters minimum');
    await pageA.fill('input[aria-label="Confirm unlock passphrase"]', "short");
    await pageA.click('button:has-text("Create email-free Passkey")');
    await pageA.waitForSelector('text=at least 12 characters');

    const pwA = "syz-audit-passphrase-2026";
    await pageA.fill("#opt-pw", pwA);
    await pageA.fill('input[aria-label="Confirm unlock passphrase"]', "mismatch-passphrase");
    await pageA.click('button:has-text("Create email-free Passkey")');
    await pageA.waitForSelector('text=Passphrases do not match');

    await pageA.fill('input[aria-label="Confirm unlock passphrase"]', pwA);
    await pageA.click('button:has-text("Create email-free Passkey")');
    await pageA.waitForSelector('text=Save your 256-bit recovery key', { timeout: 15000 });
    assert.ok(await pageA.locator('button:has-text("Download .txt")').isVisible());
    pass("Auth passphrase counter, confirm check, registration & Download .txt");

    await pageA.check('input[type="checkbox"]');
    await pageA.click('button:has-text("Continue to Syz")');
    await pageA.waitForSelector('text=Create a new space');
    state.allowAuthMe401 = false;

    // 2. Create space
    await pageA.fill('input[aria-label="Space name"]', "UX Audit Space");
    await pageA.fill('input[aria-label="Space description"]', "Live UX verification");
    await pageA.fill('input[aria-label="Your pseudonymous alias"]', "River");
    await pageA.click('button:has-text("Create encrypted space")');
    await pageA.waitForSelector('text=Welcome, River', { timeout: 15000 });
    const spaceUrl = pageA.url();
    const spaceId = spaceUrl.match(/\/spaces\/([0-9a-f-]{36})/i)?.[1];
    assert.ok(spaceId, `Expected spaceId in URL ${spaceUrl}`);
    if (!createdSpaceIds.includes(spaceId)) createdSpaceIds.push(spaceId);

    // 3. Onboarding Radix dialog + Escape + checklist 24x24 targets
    await pageA.keyboard.press("Escape");
    await pageA.waitForSelector('text=Welcome, River', { state: "detached" });
    await pageA.click('button[aria-label="Open guide"]');
    await pageA.waitForSelector('text=Getting started');
    const checkBoxRect = await pageA.locator('button[role="checkbox"]').first().boundingBox();
    assert.ok(checkBoxRect && checkBoxRect.width >= 24 && checkBoxRect.height >= 24, `Checklist target too small: ${JSON.stringify(checkBoxRect)}`);
    const helpRect = await pageA.locator('button[aria-label="About encryption epochs"]').boundingBox();
    assert.ok(helpRect && helpRect.width >= 24 && helpRect.height >= 24, `HelpTip target too small: ${JSON.stringify(helpRect)}`);
    pass("Onboarding Radix Escape dismiss & >=24px touch targets");

    // 4. PasteDraftModal orphan resource warning
    await pageA.click('button:has-text("Paste notes")');
    await pageA.waitForSelector('textarea[aria-label="Paste chat notes or bullet list"]');
    await pageA.fill('textarea[aria-label="Paste chat notes or bullet list"]', "TO: Orphan test\nUSING: rope");
    await pageA.waitForSelector('text=Add at least one');
    await pageA.keyboard.press("Escape");
    await pageA.waitForSelector('textarea[aria-label="Paste chat notes or bullet list"]', { state: "detached" });
    pass("PasteDraftModal Radix dialog & orphan USING warning");

    // 5. Create Goal & check ?goal= sync
    await pageA.fill('input[aria-label="New TO goal title"]', "Host clinic");
    await pageA.click('button:has-text("Add TO")');
    await pageA.waitForSelector('h2:has-text("Host clinic")');
    assert.ok(pageA.url().includes("?goal="), `Expected ?goal= in URL: ${pageA.url()}`);
    assert.equal(await pageA.locator("h1").count(), 1, "Should only have one <h1>");

    // Publish checklist visible & Publish button disabled
    await pageA.waitForSelector('text=Ready to publish checklist:');
    assert.equal(await pageA.locator('button:has-text("Publish to Executing")').isDisabled(), true);

    // Inline edit goal
    await pageA.click('button[aria-label="Edit goal details"]');
    await pageA.fill('textarea[aria-label="Goal description"]', "Monthly neighborhood clinic.");
    await pageA.fill('input[aria-label="Intent or why this matters"]', "Keep care accessible.");
    await pageA.fill("#goal-due-input", "2026-12-28");
    await pageA.click('button:has-text("Save goal")');
    await pageA.waitForSelector('text=Monthly neighborhood clinic.');
    await pageA.waitForSelector('text=Keep care accessible.');
    pass("Goal ?goal= sync, single h1, publish checklist, & inline goal edit");

    // 6. Add BY method + unsafe URL rejection + valid resource edit + Turn into TO
    await pageA.fill('input[aria-label="New BY method title"]', "Set up tables");
    await pageA.fill('input[aria-label="Estimated minutes"]', "30");
    await pageA.click('button:has-text("Add BY")');
    await pageA.waitForSelector('text=Set up tables');

    await pageA.click('button:has-text("+ Add USING")');
    await pageA.fill('input[aria-label="New USING name"]', "Vault link");
    await pageA.selectOption('select[aria-label="New USING kind"]', "permission_ref");
    await pageA.fill('input[aria-label="External vault URL"]', "javascript:alert(1)");
    // Bypass native type=url bubble check via JS submit or evaluate to verify React handler blocks it
    await pageA.locator('input[aria-label="External vault URL"]').evaluate((el) => el.form.noValidate = true);
    await pageA.click('button:has-text("Save USING")');
    await pageA.waitForSelector('text=must start with http:// or https://');
    assert.equal(await pageA.locator('a[href^="javascript:"]').count(), 0);

    await pageA.fill('input[aria-label="External vault URL"]', "https://vault.example.org/clinic");
    await pageA.click('button:has-text("Save USING")');
    await pageA.waitForSelector('a[href="https://vault.example.org/clinic"]');

    // Edit resource inline
    await pageA.click('button[aria-label="Edit Vault link"]');
    await pageA.fill('input[aria-label="Quantity label"]', "1 key");
    await pageA.selectOption('select[aria-label="Resource status"]', "available");
    await pageA.click('button:has-text("Save USING")');
    await pageA.waitForSelector('text=×1 key');
    pass("Safe external URL validation & inline resource edit");

    // Add second resource & Turn into TO with custom title
    await pageA.click('button:has-text("+ Add USING")');
    await pageA.fill('input[aria-label="New USING name"]', "Flyers");
    await pageA.selectOption('select[aria-label="New USING kind"]', "consumable");
    await pageA.click('button:has-text("Save USING")');
    await pageA.waitForSelector('text=Flyers');

    await pageA.click('button:has-text("Turn into TO")');
    await pageA.fill('input[aria-label="New upstream TO goal title"]', "Print clinic flyers");
    await pageA.click('button:has-text("Create TO goal")');
    await pageA.waitForSelector('h2:has-text("Print clinic flyers")');
    await pageA.waitForSelector('button:has-text("Host clinic")');

    // Navigate back to Host clinic, mark Flyers available, publish (still Blocked upstream until Print clinic flyers is done)
    await pageA.click('button:has-text("Host clinic")');
    await pageA.waitForSelector('h2:has-text("Host clinic")');
    await pageA.selectOption('select[aria-label="Status for Flyers"]', "available");
    await pageA.waitForTimeout(300);
    await pageA.click('button:has-text("Publish to Executing")');
    await pageA.waitForSelector('text=Mark completed');
    await pageA.screenshot({ path: path.join(OUT_DIR, "node-dark.png") });

    // Confirm Blocked (1) shows on Ready tab while Print clinic flyers is still Exploring
    await pageA.click('button[role="tab"]:has-text("Ready")');
    await pageA.waitForSelector('button[role="tab"]:has-text("Blocked (1)")');

    // Complete upstream producer goal `Print clinic flyers` so Host clinic becomes Ready
    await pageA.click('button[role="tab"]:has-text("Needs scoping")');
    await pageA.click('button:has-text("Print clinic flyers")');
    await pageA.waitForSelector('h2:has-text("Print clinic flyers")');
    await pageA.fill('input[aria-label="New BY method title"]', "Run printer");
    await pageA.locator('form input[type="checkbox"]').last().check();
    await pageA.click('button:has-text("Add BY")');
    await pageA.waitForSelector('text=Run printer');
    await pageA.click('button:has-text("Publish to Executing")');
    await pageA.waitForSelector('text=Mark completed');
    await pageA.click('button:has-text("Mark completed")');
    await pageA.waitForSelector('button:has-text("Reopen")');
    pass("Turn into TO with editable title, Blocked (1) count & publish flow");

    // 7. ReadyQueueView: Commit -> My part done -> Completed by you (no flip back)
    await pageA.click('button[role="tab"]:has-text("Ready")');
    await pageA.waitForSelector('text=Set up tables', { timeout: 15000 });
    await pageA.click('button:has-text("Commit")');
    await pageA.waitForSelector('text=Committed: River');
    await pageA.waitForSelector('button:has-text("My part done")');
    await pageA.waitForSelector('button:has-text("Complete step")');
    await pageA.click('button:has-text("My part done")');
    await pageA.waitForSelector('text=Completed by you');
    await pageA.waitForSelector('button:has-text("Re-commit")');
    assert.equal(await pageA.locator('text=Gap (').count(), 0, "Should not show Gap after completion");
    await pageA.click('button:has-text("Copy briefing")');
    await pageA.waitForSelector('text=Copied briefing');
    await pageA.waitForSelector('button[role="tab"]:has-text("Blocked (")');
    pass("ReadyQueue Commit -> My part done -> Completed by you, aliases, briefing & Blocked count");

    // 8. Syzygy MiniMap + Daylight toggle + Galaxy direct producer edges
    // Collapse the getting-started checklist so the canvas is framed cleanly in screenshots
    const collapseBtn = pageA.locator('button[aria-label="Collapse getting started checklist"]');
    if (await collapseBtn.isVisible()) await collapseBtn.click();
    await pageA.click('button[role="tab"]:has-text("Syzygy")');
    await pageA.waitForSelector('.react-flow__node', { timeout: 15000 });
    await pageA.waitForSelector('.react-flow__minimap-node', { timeout: 10000 });
    await pageA.locator('.syz-flow').scrollIntoViewIfNeeded();
    const miniCount = await pageA.locator('.react-flow__minimap-node').count();
    assert.ok(miniCount >= 2, `Expected >=2 minimap nodes, got ${miniCount}`);
    assert.ok((await pageA.locator('.react-flow__attribution').count()) >= 1, "React Flow attribution should be present");
    await pageA.waitForTimeout(500);
    await pageA.screenshot({ path: path.join(OUT_DIR, "syzygy-dark.png") });

    await pageA.click('button[aria-label="Toggle theme"]');
    await pageA.waitForTimeout(180);
    const clsAfterToggle = await pageA.evaluate(() => document.documentElement.className);
    assert.ok(!clsAfterToggle.includes("dark") && !clsAfterToggle.includes("theme-switching"), `Unexpected html class: ${clsAfterToggle}`);
    await pageA.screenshot({ path: path.join(OUT_DIR, "syzygy-light.png") });

    await pageA.click('button[role="tab"]:has-text("Galaxy")');
    await pageA.waitForSelector('.react-flow__node', { timeout: 10000 });
    await pageA.waitForTimeout(600);
    const galaxyEdges = await pageA.locator('.react-flow__edge').count();
    assert.ok(galaxyEdges >= 1, `Expected >=1 direct producer->consumer edge in Galaxy, got ${galaxyEdges}`);
    await pageA.screenshot({ path: path.join(OUT_DIR, "galaxy-light.png") });
    await pageA.click('button[aria-label="Toggle theme"]');
    await pageA.waitForTimeout(120);
    pass("Syzygy MiniMap renders, Daylight toggle clean, Galaxy shows produced_by_goal_id edge");

    // 9. CloneModal root selection + Trash restore + Activity drawer
    await pageA.click('button[role="tab"]:has-text("Ready")');
    await pageA.click('button[role="tab"]:has-text("All goals")');
    await pageA.locator('button:has-text("Host clinic")').first().click();
    await pageA.waitForSelector('h2:has-text("Host clinic")');
    await pageA.click('button:has-text("Clone")');
    await pageA.waitForSelector('text=Clone upstream subgraph');
    await pageA.fill("#clone-suffix", " (Copy 2)");
    await pageA.locator('[role="dialog"] button:has-text("Clone ")').click();
    await pageA.waitForSelector('h2:has-text("Host clinic (Copy 2)")', { timeout: 15000 });
    pass("CloneModal opens cloned root goal (not unordered upstream)");

    await pageA.click('button:has-text("Delete (undoable)")');
    await pageA.waitForSelector('text=Moved "Host clinic (Copy 2)" to trash.');
    await pageA.click('button[aria-label="Trash"]');
    await pageA.waitForSelector('text=Trash (1)');
    await pageA.waitForSelector('text=Host clinic (Copy 2)');
    await pageA.click('button:has-text("Restore")');
    await pageA.waitForSelector('text=Trash is empty.');
    await pageA.keyboard.press("Escape");

    await pageA.click('button[aria-label="Activity log"]');
    await pageA.waitForSelector('text=Activity log');
    await pageA.waitForSelector('text=River');
    await pageA.keyboard.press("Escape");
    pass("Trash drawer restore & Activity drawer with alias");

    // 10. CirclesPanel + goal visibility + ObjectionDrawer
    await pageA.click('button[role="tab"]:has-text("Circles")');
    await pageA.waitForSelector('text=Create sociocratic circle');
    await pageA.fill('input[aria-label="Circle name"]', "Ops Crew");
    await pageA.check('input[type="checkbox"]');
    await pageA.click('button:has-text("Create circle")');
    await pageA.waitForSelector('h3:has-text("Ops Crew")', { timeout: 15000 });
    await pageA.click('button:has-text("1 member(s)")');
    await pageA.waitForSelector('text=River (you)');
    pass("CirclesPanel create restricted circle & expandable member roster with alias");

    await pageA.click('button[role="tab"]:has-text("Ready")');
    await pageA.click('button[role="tab"]:has-text("All goals")');
    await pageA.locator('button', { hasText: "Host clinic" }).filter({ hasNotText: "Copy 2" }).first().click();
    await pageA.waitForSelector('h2:has-text("Host clinic")');
    const opsVal = await pageA.locator('select[aria-label="Goal visibility and circle scope"] option:has-text("Ops Crew")').getAttribute("value");
    assert.ok(opsVal && opsVal.startsWith("restricted:"), `Unexpected circle option value: ${opsVal}`);
    await pageA.selectOption('select[aria-label="Goal visibility and circle scope"]', opsVal);
    await pageA.waitForSelector('text=restricted');

    await pageA.click('button:has-text("Questions & Objections")');
    await pageA.waitForSelector('text=encrypted with the shared');
    await pageA.fill('textarea[aria-label="Rationale"]', "Do we have extra chairs?");
    await pageA.click('button:has-text("Post question")');
    await pageA.waitForSelector('text=Do we have extra chairs?');
    await pageA.click('button:has-text("In discussion")');
    await pageA.waitForSelector('text=in_discussion');
    await pageA.keyboard.press("Escape");
    await pageA.waitForSelector('text=1 Q');
    pass("Goal visibility switch, ObjectionDrawer Space-Key warning, In discussion & 1 Q badge");

    // 11. MembersPanel: active unclaimed invites, revoke, reject pending steward, rename space, export confirm
    await pageA.click('button[role="tab"]:has-text("Members")');
    await pageA.waitForSelector('text=Create one-time invite');
    await pageA.fill('input[aria-label="Steward invite label"]', "Pending Stew");
    await pageA.selectOption('select[aria-label="Invited role"]', "steward");
    await pageA.click('button:has-text("Generate link")');
    await pageA.waitForSelector('code:has-text("/join/")');
    const inviteUrl = (await pageA.locator('code:has-text("/join/")').textContent()).trim();
    await pageA.waitForSelector('text=Active unclaimed invites (1)');

    await pageA.fill('input[aria-label="Steward invite label"]', "To Revoke");
    await pageA.click('button:has-text("Generate link")');
    await pageA.waitForSelector('text=Active unclaimed invites (2)');
    const toRevokeRow = pageA.locator('div:has-text("To Revoke")').filter({ has: pageA.locator('button:has-text("Revoke")') }).last();
    await toRevokeRow.locator('button:has-text("Revoke")').click();
    await pageA.waitForSelector('text=Active unclaimed invites (1)');

    // User B claims pending steward invite
    const ctxB = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: "dark" });
    const pageB = await ctxB.newPage();
    attachObservers(pageB, "B", state);
    await addVirtualAuth(pageB, { hasPrf: true });
    state.allowAuthMe401 = true;
    await pageB.goto(inviteUrl, { waitUntil: "networkidle" });
    await pageB.click('button:has-text("Create email-free Passkey")');
    await pageB.waitForSelector('text=Save your 256-bit recovery key', { timeout: 15000 });
    await pageB.check('input[type="checkbox"]');
    await pageB.click('button:has-text("Continue to Syz")');
    await pageB.waitForSelector('button:has-text("Claim invite")');
    await pageB.click('button:has-text("Claim invite")');
    await pageB.waitForSelector('text=Waiting for steward approval');
    assert.equal(new URL(pageB.url()).pathname, "/", `Expected /join/:token cleared, got ${pageB.url()}`);
    assert.ok(await pageB.locator('button:has-text("Refresh")').isVisible());
    await ctxB.close();
    state.allowAuthMe401 = false;

    // User A rejects pending steward (should NOT hit 409 SOLE_STEWARD_LOCKOUT)
    await pageA.click('button[role="tab"]:has-text("Ready")');
    await pageA.click('button[role="tab"]:has-text("Members")');
    await pageA.waitForSelector('text=Pending approval (1)', { timeout: 15000 });
    await pageA.click('button:has-text("Reject")');
    await pageA.waitForSelector('text=Reject join request?');
    await pageA.locator('[role="dialog"] button:has-text("Reject")').click();
    await pageA.waitForSelector('text=Pending join request rejected.');
    pass("Invite list/revoke, /join/:token cleanup & pending steward rejection");

    // Rename space + Export JSON confirm
    await pageA.click('button:has-text("Rename space")');
    await pageA.fill('input[aria-label="Space name"]', "UX Audit Renamed");
    await pageA.click('button:has-text("Save space details")');
    await pageA.waitForSelector('h1:has-text("UX Audit Renamed")');

    await pageA.click('button[aria-label="Export JSON"]');
    await pageA.waitForSelector('text=Export unencrypted JSON?');
    await pageA.keyboard.press("Escape");
    await pageA.waitForSelector('text=Export unencrypted JSON?', { state: "detached" });
    pass("Rename space & Export JSON plaintext confirmation dialog");

    // 12. Mobile NodeFocusView order-first screenshot
    await pageA.setViewportSize({ width: 390, height: 844 });
    await pageA.click('button[role="tab"]:has-text("Ready")');
    await pageA.click('button[role="tab"]:has-text("All goals")');
    await pageA.locator('button', { hasText: "Host clinic" }).filter({ hasNotText: "Copy 2" }).first().click();
    await pageA.waitForSelector('h2:has-text("Host clinic")');
    const h1Box = await pageA.locator("h1").first().boundingBox();
    assert.ok(h1Box && h1Box.width >= 150, `Expected readable mobile header title width >=150px, got ${JSON.stringify(h1Box)}`);
    const centerBox = await pageA.locator('h2:has-text("Host clinic")').boundingBox();
    const upBox = await pageA.locator('h2:has-text("Upstream")').boundingBox();
    assert.ok(centerBox && upBox && centerBox.y < upBox.y, `Expected center card above Upstream on mobile: center=${centerBox?.y} up=${upBox?.y}`);
    await pageA.screenshot({ path: path.join(OUT_DIR, "node-mobile.png") });
    pass("Mobile NodeFocusView shows current TO node above Upstream");

    // 13. Offline reload check
    await pageA.setViewportSize({ width: 1280, height: 860 });
    await pageA.evaluate(async () => {
      if ("serviceWorker" in navigator) {
        await navigator.serviceWorker.ready;
      }
    });
    // Wait briefly for snapshot cache write
    await pageA.waitForTimeout(500);
    state.allowOfflineErrors = true;
    await ctxA.setOffline(true);
    let offlineReloadWorked = false;
    try {
      await pageA.reload({ waitUntil: "domcontentloaded", timeout: 15000 });
      await pageA.waitForSelector('text=Vault locked', { timeout: 10000 });
      await pageA.waitForSelector('text=Offline');
      await pageA.fill('input[type="password"]', pwA);
      await pageA.click('button:has-text("Unlock vault")');
      await pageA.waitForSelector('text=Offline read-only mode.', { timeout: 15000 });
      await pageA.waitForSelector('h2:has-text("Host clinic")', { timeout: 10000 });
      offlineReloadWorked = true;
    } finally {
      await ctxA.setOffline(false);
      state.allowOfflineErrors = false;
    }
    assert.ok(offlineReloadWorked, "Offline reload should unlock and show cached snapshot");
    pass("Offline PWA reload unlocks via passphrase and renders cached snapshot");

    const csp = await pageA.evaluate(() => window.__cspViolations || []);
    assert.equal(csp.length, 0, `CSP violations: ${JSON.stringify(csp)}`);
    assert.equal(state.consoleErrors.length, 0, `Console errors: ${JSON.stringify(state.consoleErrors)}`);
    assert.equal(state.pageErrors.length, 0, `Page errors: ${JSON.stringify(state.pageErrors)}`);
    assert.equal(state.httpErrors.length, 0, `HTTP errors: ${JSON.stringify(state.httpErrors)}`);
    pass("Zero CSP, console, page, or HTTP >= 400 errors");

    console.log(`\nSUMMARY: ${state.checks.length} checks passed`);
    if (state.consoleWarnings.length > 0) {
      console.log(`WARNINGS (${state.consoleWarnings.length}):`, state.consoleWarnings.slice(0, 10));
    }
    await ctxA.close();
  } finally {
    if (state.httpErrors.length) console.log("HTTP_ERRORS=" + JSON.stringify(state.httpErrors));
    if (state.consoleErrors.length) console.log("CONSOLE_ERRORS=" + JSON.stringify(state.consoleErrors));
    if (state.pageErrors.length) console.log("PAGE_ERRORS=" + JSON.stringify(state.pageErrors));
    console.log("CREATED_USERS=" + JSON.stringify(createdUserIds));
    console.log("CREATED_SPACES=" + JSON.stringify(createdSpaceIds));
    if (CLEANUP_SQL_PATH) {
      const uuidRe = /^[0-9a-f-]{36}$/i;
      const spaces = [...new Set(createdSpaceIds)].filter((id) => uuidRe.test(id));
      const users = [...new Set(createdUserIds)].filter((id) => uuidRe.test(id));
      const lines = ["BEGIN;"];
      if (spaces.length > 0) {
        lines.push(`DELETE FROM spaces WHERE id IN (${spaces.map((id) => `'${id}'`).join(", ")});`);
      }
      if (users.length > 0) {
        lines.push(`DELETE FROM users WHERE id IN (${users.map((id) => `'${id}'`).join(", ")});`);
      }
      lines.push("COMMIT;", "");
      fs.mkdirSync(path.dirname(CLEANUP_SQL_PATH), { recursive: true });
      fs.writeFileSync(CLEANUP_SQL_PATH, lines.join("\n"), "utf8");
      console.log("WROTE_CLEANUP_SQL=" + CLEANUP_SQL_PATH);
    }
    await browser.close();
  }
}

main().catch((err) => {
  console.error("AUDIT FAILED:", err);
  process.exit(1);
});
