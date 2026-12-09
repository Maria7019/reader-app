const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const core = require('../security-core.js');

test('account and cloud modules parse without runtime syntax errors', () => {
  for (const file of ['auth-session-store.js','auth-rest.js','cloud-sync.js','auth-ui.js']) {
    const source = fs.readFileSync(path.join(__dirname, '..', file), 'utf8');
    assert.doesNotThrow(() => new Function(source), file + ' must parse');
  }
});

test('password reset can rewrap the same DEK using the independent recovery key', async () => {
  const data = { books: [{ title: 'Private title', notes: ['private note'] }], disciplines: ['Литература'] };
  const created = await core.createVault(data, 'original vault password 2026');
  const changed = await core.rewrapPasswordWithRecovery(created.record, created.recoveryCode, 'replacement vault password 2026');
  assert.equal(core.validateRecord(changed), true);
  const newKey = await core.unlockWithPassword(changed, 'replacement vault password 2026');
  assert.deepEqual(await core.decryptLibrary(changed, newKey), data);
  await assert.rejects(core.unlockWithPassword(changed, 'original vault password 2026'));
  const recoveryKey = await core.unlockWithRecoveryCode(changed, created.recoveryCode);
  assert.deepEqual(await core.decryptLibrary(changed, recoveryKey), data);
});

test('recovery-key password rewrap rejects a wrong recovery key without changing the source record', async () => {
  const created = await core.createVault({ books: [], disciplines: [] }, 'original vault password 2026');
  const original = JSON.stringify(created.record);
  await assert.rejects(core.rewrapPasswordWithRecovery(created.record, 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA', 'replacement vault password 2026'));
  assert.equal(JSON.stringify(created.record), original);
});

test('device-only vault can be upgraded to password wrapping with its recovery key', async () => {
  const data = { books: [], disciplines: ['Философия'] };
  const created = await core.createVault(data, null);
  const upgraded = await core.rewrapPasswordWithRecovery(created.record, created.recoveryCode, 'new cloud vault password 2026');
  assert.ok(upgraded.passwordWrap);
  assert.equal(upgraded.deviceWrap, null);
  const key = await core.unlockWithPassword(upgraded, 'new cloud vault password 2026');
  assert.deepEqual(await core.decryptLibrary(upgraded, key), data);
});

test('mobile PWA manifest declares install metadata and app icons', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'manifest.webmanifest'), 'utf8'));
  assert.equal(manifest.name, 'Inkly — книжный дневник');
  assert.equal(manifest.display, 'standalone');
  assert.ok(manifest.icons.some(icon => icon.sizes === '192x192'));
  assert.ok(manifest.icons.some(icon => icon.sizes === '512x512'));
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(html, /rel="manifest" href="\.\/manifest\.webmanifest"/);
  assert.match(html, /<script src="\.\/pwa-register\.js"><\/script>/);
  const registration = fs.readFileSync(path.join(__dirname, '..', 'pwa-register.js'), 'utf8');
  assert.match(registration, /serviceWorker\.register\('\.\/service-worker\.js'/);
});

test('service worker does not intercept cross-origin Supabase traffic', () => {
  const sw = fs.readFileSync(path.join(__dirname, '..', 'service-worker.js'), 'utf8');
  assert.match(sw, /if\(url\.origin!==self\.location\.origin\)return/);
  assert.match(sw, /if\(request\.method!=='GET'\)return/);
});


const vaultRuntime = require('../vault-runtime.js');

function memoryStore() {
  let saved = null;
  return {
    async readVault() { return saved ? structuredClone(saved) : null; },
    async writeVault(record, deviceKey) { saved = structuredClone({ record, deviceKey: deviceKey || null }); return true; },
    async readSaved() { return saved ? structuredClone(saved) : null; }
  };
}

test('cloud refresh requires a verified local backup and both vault credentials', async () => {
  const store = memoryStore();
  const setup = vaultRuntime.create({ store, crypto: core });
  await setup.initialize();
  await setup.prepareSetup({ books: [{ title: 'Local book' }], disciplines: ['Local'] }, 'local vault password 2026');
  await setup.confirmSetup();

  const runtime = vaultRuntime.create({ store, crypto: core });
  await runtime.initialize();
  await runtime.unlockWithPassword('local vault password 2026');
  const backup = await runtime.exportEncryptedEnvelope();

  const remoteData = { books: [{ title: 'Cloud book', notes: ['remote note'] }], disciplines: ['Cloud'] };
  const remote = await core.createVault(remoteData, 'cloud vault password 2026');

  await assert.rejects(
    runtime.replaceWithEncryptedEnvelope(remote.record, 'local vault password 2026', 'cloud vault password 2026', 'password', backup, false),
    /резервную копию/
  );
  await assert.rejects(
    runtime.replaceWithEncryptedEnvelope(remote.record, 'wrong local password 2026', 'cloud vault password 2026', 'password', backup, true)
  );
  await assert.rejects(
    runtime.replaceWithEncryptedEnvelope(remote.record, 'local vault password 2026', 'wrong cloud password 2026', 'password', backup, true)
  );

  assert.equal(runtime.getStatus(), 'unlocked');
  assert.equal(runtime.getData().books[0].title, 'Local book');
  assert.equal((await store.readSaved()).record.payload.ciphertext, backup.payload.ciphertext);

  const result = await runtime.replaceWithEncryptedEnvelope(
    remote.record, 'local vault password 2026', 'cloud vault password 2026', 'password', backup, true
  );
  assert.equal(result.status, 'locked');
  assert.equal(result.books, 1);
  assert.deepEqual((await store.readSaved()).record, remote.record);
});

test('cloud refresh refuses to replace local data if it changed after backup export', async () => {
  const store = memoryStore();
  const setup = vaultRuntime.create({ store, crypto: core });
  await setup.initialize();
  await setup.prepareSetup({ books: [{ title: 'Before' }], disciplines: [] }, 'local vault password 2026');
  await setup.confirmSetup();

  const runtime = vaultRuntime.create({ store, crypto: core });
  await runtime.initialize();
  await runtime.unlockWithPassword('local vault password 2026');
  const backup = await runtime.exportEncryptedEnvelope();
  await runtime.save({ books: [{ title: 'Changed after backup' }], disciplines: [] });
  const remote = await core.createVault({ books: [{ title: 'Cloud' }], disciplines: [] }, 'cloud vault password 2026');

  await assert.rejects(
    runtime.replaceWithEncryptedEnvelope(remote.record, 'local vault password 2026', 'cloud vault password 2026', 'password', backup, true),
    /изменилась после создания резервной копии/
  );
  assert.equal(runtime.getData().books[0].title, 'Changed after backup');
});


test('account UI requires an encrypted, import-compatible backup before cloud replacement', () => {
  const ui = fs.readFileSync(path.join(__dirname, '..', 'auth-ui.js'), 'utf8');
  assert.match(ui, /askBackupPassphrase\(true\)/);
  assert.match(ui, /InklySecurityCore\.encryptBackup\(root\.vaultRuntime\.getData\(\),backupPassword\)/);
  assert.match(ui, /downloadBackupText\(JSON\.stringify\(backupEnvelope,null,2\)/);
  assert.match(ui, /replaceWithEncryptedEnvelope/);
  assert.match(ui, /Сохраните скачанный зашифрованный файл/);
});


test('a fresh Inkly install starts with an empty personal library and no sample books or authors', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'index.html'), 'utf8');
  assert.match(html, /initial=\{books:\[\],disciplines:\[\]/);
  assert.doesNotMatch(html, /demo-atomic|demo-creative|Austin Kleon|Rick Rubin/);
  assert.match(html, /Авторы появятся после добавления книг/);
});
