import test from 'node:test';
import assert from 'node:assert/strict';
import { isLoopbackHostLiteral } from '../src/loopback-host.js';
import { SocialMessageNode } from '../src/social-message-node.js';
import { InactivitySettingsHttpApi } from '../src/inactivity-settings-http-api.js';
import { InactivityNotificationsHttpApi } from '../src/inactivity-notifications-http-api.js';

test('only IP literals count as loopback; localhost hostname does not', () => {
  for (const host of ['127.0.0.1', '127.5.6.7', '::1', '[::1]', '::ffff:127.0.0.1']) {
    assert.equal(isLoopbackHostLiteral(host), true, host);
  }
  for (const host of ['localhost', 'LOCALHOST', '0.0.0.0', '192.168.1.1', '127.999.1.1', 'example.com', '', null, 42]) {
    assert.equal(isLoopbackHostLiteral(host), false, String(host));
  }
});

test('HTTP APIs reject localhost bind without explicit remote-binding opt-in', () => {
  const token = 'loopback-test-token-that-is-at-least-32-bytes';
  assert.throws(
    () => new SocialMessageNode({ filePath: '/tmp/zion-loopback-test-inbox.json', bearerToken: token, host: 'localhost' }),
    /Remote binding requires/,
  );
  const service = { getSettings() {}, updateSettings() {}, resetSettings() {} };
  assert.throws(() => new InactivitySettingsHttpApi({ service, host: 'localhost' }), /Remote binding requires/);
  assert.throws(
    () => new InactivityNotificationsHttpApi({ store: { list() {}, markViewed() {} }, sessionAuthority: { authenticateToken() {} }, host: 'localhost' }),
    /Remote binding requires/,
  );
  // Loopback literals still construct fine.
  assert.ok(new InactivitySettingsHttpApi({ service, host: '127.0.0.2' }));
});
