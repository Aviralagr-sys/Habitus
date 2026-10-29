const path = require('path');
const fs = require('fs');
const { chromium } = require(path.resolve(__dirname, '../frontend/node_modules/playwright'));

async function run() {
  const browser = await chromium.launch({ headless: true });
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const page = await context.newPage();

  // Read API key
  const keyPath = path.resolve(__dirname, '../server_data/api_key.txt');
  const apiKey = fs.readFileSync(keyPath, 'utf8').trim();

  // Inject into sessionStorage and localStorage
  await page.goto('http://localhost:5173');
  await page.evaluate((k) => {
    sessionStorage.setItem('telemetry_session_api_key', k);
    localStorage.setItem('telemetry_api_key', k);
  }, apiKey);

  await page.goto('http://localhost:5173');
  await page.waitForTimeout(2000);

  // Take Command Center screenshot
  await page.screenshot({ path: path.resolve(__dirname, 'command_center.png'), fullPage: false });
  console.log('Saved evidence/command_center.png');

  // Navigate to Anomaly Analytics
  const analyticsBtn = await page.$('button:has-text("Anomaly Analytics")');
  if (analyticsBtn) {
    await analyticsBtn.click();
    await page.waitForTimeout(2000);
  }
  // Take p1 preview tasks screenshot
  await page.screenshot({ path: path.resolve(__dirname, 'p1_preview_tasks.png'), fullPage: false });
  console.log('Saved evidence/p1_preview_tasks.png');

  // Navigate to Events & Labels
  const eventsBtn = await page.$('button:has-text("Events & Labels")');
  if (eventsBtn) {
    await eventsBtn.click();
    await page.waitForTimeout(2000);
  }
  // Take p2 events journal screenshot
  await page.screenshot({ path: path.resolve(__dirname, 'p2_events_journal.png'), fullPage: false });
  console.log('Saved evidence/p2_events_journal.png');

  // Navigate to Device Explorer (Anomaly Landscape)
  const deviceBtn = await page.$('button:has-text("Device Explorer")');
  if (deviceBtn) {
    await deviceBtn.click();
    await page.waitForTimeout(2500);
  }
  // Take p3 anomaly landscape screenshot
  await page.screenshot({ path: path.resolve(__dirname, 'p3_anomaly_landscape.png'), fullPage: false });
  console.log('Saved evidence/p3_anomaly_landscape.png');

  // Toggle to 2D Heatmap
  const heatmapBtn = await page.$('button:has-text("2D Heatmap")');
  if (heatmapBtn) {
    await heatmapBtn.click();
    await page.waitForTimeout(1500);
    await page.screenshot({ path: path.resolve(__dirname, 'p3_anomaly_landscape_heatmap.png'), fullPage: false });
    console.log('Saved evidence/p3_anomaly_landscape_heatmap.png');
  }

  // Navigate to Telemetry & Logs
  const logsBtn = await page.$('button:has-text("Telemetry & Logs")');
  if (logsBtn) {
    await logsBtn.click();
    await page.waitForTimeout(2000);
  }
  // Take p4 logs screenshot
  await page.screenshot({ path: path.resolve(__dirname, 'p4_logs.png'), fullPage: false });
  console.log('Saved evidence/p4_logs.png');

  // Navigate to Settings & Ops (Peers & Namespaces)
  const settingsBtn = await page.$('button:has-text("Settings & Ops")');
  if (settingsBtn) {
    await settingsBtn.click();
    await page.waitForTimeout(2000);
    const peersTabBtn = await page.$('button:has-text("Peers & Namespaces")');
    if (peersTabBtn) {
      await peersTabBtn.click();
      await page.waitForTimeout(1500);
    }
  }
  // Take p5 peers screenshot
  await page.screenshot({ path: path.resolve(__dirname, 'p5_peers.png'), fullPage: false });
  console.log('Saved evidence/p5_peers.png');

  await browser.close();
}

run().catch((err) => {
  console.error('Screenshot run error:', err);
  process.exit(1);
});
