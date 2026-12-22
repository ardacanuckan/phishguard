// Opens a separate Chromium window with the extension loaded and the demo site running.
import { launch } from './browser.mjs';
import { startServer, PORT } from '../test-site/server.mjs';

const server = await startServer();
const { context } = await launch({ headless: false });
const page = context.pages()[0] || (await context.newPage());
await page.goto(`http://demo.localhost:${PORT}/`);
console.log(`Demo running at http://demo.localhost:${PORT}/ — close the browser window to stop.`);
context.on('close', () => {
  server.close();
  process.exit(0);
});
