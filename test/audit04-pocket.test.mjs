import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { decryptJson } from '../lib/crypto-vault.mjs';
import { readUiState, syncPocketFromPanel } from '../lib/panel-service.mjs';

test('焦点刷新返回时保留用户刚修改的同步选项，更新后原保险箱令牌仍可取回', async t => {
  const tmpBase = os.tmpdir();
  const root = fs.mkdtempSync(path.join(tmpBase, 'audit04-pocket-'));
  t.after(() => {
    assert.equal(path.dirname(root), tmpBase);
    fs.rmSync(root, { recursive: true, force: true });
  });
  const env = {
    homeDir: path.join(root, 'home'),
    localAppData: path.join(root, 'local'),
    appData: path.join(root, 'roaming'),
    nodeExe: path.join(root, 'node.fixture'),
    hostName: 'test-host', userName: 'test-user', platform: 'linux',
  };
  fs.writeFileSync(env.nodeExe, 'test runtime');
  const destDir = path.join(root, 'pocket');
  const passphrase = 'synthetic-fixture-passphrase';
  const oldToken = 'original-pocket-fixture';
  const syncOptions = { env, destDir, sessionPassphrase: passphrase, exeProbe: () => '' };
  assert.equal(syncPocketFromPanel({
    ...syncOptions, withRuntime: false, useGhToken: true, ghTokenReader: () => oldToken,
  }).ok, true);

  const status = level => ({
    selectedDestDir: destDir, statusLevel: level, hasSessionPassphrase: true,
    drives: [], manifest: { capture: {}, excludes: {} }, uiState: readUiState(env),
  });
  let finishRefresh;
  let syncArgs;
  let ghReads = 0;
  class MockApp {
    async connect() {}
    getHostContext() { return {}; }
    async callServerTool({ name, arguments: args }) {
      if (name === 'pocket_ui_status') {
        return new Promise(resolve => { finishRefresh = resolve; });
      }
      assert.equal(name, 'pocket_ui_sync');
      syncArgs = args;
      const result = syncPocketFromPanel({
        ...syncOptions, ...args, ghTokenReader: () => { ghReads++; return 'other-fixture'; },
      });
      return { structuredContent: { ok: result.ok, status: status('fresh') } };
    }
  }

  const listeners = {};
  const view = { addEventListener(name, fn) { listeners[name] = fn; } };
  const document = {
    activeElement: null,
    getElementById: id => id === 'root' ? view : null,
    addEventListener() {},
  };
  const source = fs.readFileSync(new URL('../ui/src/app.js', import.meta.url), 'utf8')
    .replace(/^import\s*\{[^}]*\}\s*from\s*['"][^'"]+['"];/, '');
  const ui = vm.runInNewContext(source + '\n;({ app, state, silentRefreshStatus, runSync })', {
    App: MockApp,
    applyDocumentTheme() {},
    applyHostFonts() {},
    applyHostStyleVariables() {},
    document,
    setTimeout: () => 1,
    clearTimeout() {},
  });
  await new Promise(resolve => setImmediate(resolve));
  ui.app.ontoolresult({ structuredContent: { initialStatus: status('changes_pending') } });
  assert.equal(ui.state.withRuntime, false);

  const pending = ui.silentRefreshStatus();
  listeners.change({ target: { id: 'chk-use-gh', checked: false } });
  listeners.change({ target: { id: 'chk-with-runtime', checked: true } });
  finishRefresh({ structuredContent: status('fresh') });
  await pending;
  assert.equal(ui.state.status.statusLevel, 'fresh');
  await ui.runSync();

  assert.equal(syncArgs.useGhToken, false);
  assert.equal(syncArgs.withRuntime, true);
  assert.equal(ghReads, 0);
  const vault = JSON.parse(fs.readFileSync(path.join(destDir, 'vault', 'vault.enc.json'), 'utf8'));
  assert.equal(decryptJson(vault, passphrase).secrets.githubToken, oldToken);
  assert.equal(fs.readFileSync(path.join(destDir, 'runtime', 'node.fixture'), 'utf8'), 'test runtime');
});
