import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { ResendEmailAdapter, escapeHtml as resendEscapeHtml } from '@custom-auth/adapter-resend';
import { SmtpEmailAdapter, escapeHtml as smtpEscapeHtml } from '@custom-auth/adapter-nodemailer';
import { mockGlobalFetch, jsonResponse } from '../helpers/mock-fetch.mts';

describe('Email adapters (@custom-auth/adapter-resend & @custom-auth/adapter-nodemailer)', () => {
  test('ResendEmailAdapter escapes HTML/attributes in templates, preserves plain text, handles API errors, and enforces timeoutMs', async () => {
    assert.equal(
      resendEscapeHtml('<a href="x&y">\'test\'</a>'),
      '&lt;a href=&quot;x&amp;y&quot;&gt;&#39;test&#39;&lt;/a&gt;'
    );

    const fetchMock = mockGlobalFetch(async (_url, init) => {
      if (init.headers && new Headers(init.headers).get('authorization') === 'Bearer bad-key') {
        return jsonResponse({ message: 'Invalid API key' }, 401);
      }
      return jsonResponse({ id: 'email-123' }, 200);
    });

    try {
      const adapter = new ResendEmailAdapter({
        apiKey: 're_test_key',
        from: 'Auth <noreply@example.com>',
        timeoutMs: 5000,
      });

      const xssUrl = 'https://app.example.com/verify?q="><script>alert(1)</script>&x=1';
      await adapter.sendVerificationEmail('user@example.com', xssUrl);
      await adapter.sendPasswordResetEmail('user@example.com', xssUrl);
      await adapter.sendMagicLinkEmail('user@example.com', xssUrl);
      await adapter.sendOtpEmail('user@example.com', '<script>999999</script>');

      assert.equal(fetchMock.calls.length, 4);
      for (const call of fetchMock.calls) {
        assert.equal(call.url, 'https://api.resend.com/emails');
        assert.equal(call.init.method, 'POST');
        assert.equal(call.headers.get('authorization'), 'Bearer re_test_key');
        assert.ok(call.init.signal instanceof AbortSignal, 'Expected AbortSignal timeout on fetch');

        const payload = JSON.parse(call.bodyText!);
        assert.equal(payload.from, 'Auth <noreply@example.com>');
        assert.deepEqual(payload.to, ['user@example.com']);
        assert.equal(payload.html.includes('<script>'), false, 'Raw <script> tag must be escaped in HTML');
        assert.equal(payload.html.includes('"><script>'), false, 'Attribute breakout must be escaped in HTML');
        assert.equal(payload.html.includes('&lt;script&gt;'), true);
      }

      assert.throws(
        () => new ResendEmailAdapter({ apiKey: 're_test', from: 'a@b.com', timeoutMs: 0 }),
        /timeoutMs/i
      );

      const failingAdapter = new ResendEmailAdapter({
        apiKey: 'bad-key',
        from: 'Auth <noreply@example.com>',
      });
      await assert.rejects(
        () => failingAdapter.sendMagicLinkEmail('user@example.com', 'https://app.example.com/ok'),
        /Invalid API key/
      );
    } finally {
      fetchMock.restore();
    }

    // Timeout aborts a hanging fetch request deterministically
    const hangingFetch = mockGlobalFetch((_url, init) => {
      return new Promise<Response>((_resolve, reject) => {
        const keepAlive = setTimeout(() => reject(new Error('Expected abort timeout')), 1000);
        init.signal?.addEventListener(
          'abort',
          () => {
            clearTimeout(keepAlive);
            reject(init.signal?.reason ?? new Error('Aborted'));
          },
          { once: true }
        );
      });
    });
    try {
      const fastTimeoutAdapter = new ResendEmailAdapter({
        apiKey: 're_test_key',
        from: 'Auth <noreply@example.com>',
        timeoutMs: 25,
      });
      await assert.rejects(
        () => fastTimeoutAdapter.sendMagicLinkEmail('user@example.com', 'https://app.example.com/ok')
      );
    } finally {
      hangingFetch.restore();
    }
  });

  test('SmtpEmailAdapter escapes HTML/attributes, sends through mock transporter, and verifies connection', async () => {
    assert.equal(
      smtpEscapeHtml('<script>"test"</script>'),
      '&lt;script&gt;&quot;test&quot;&lt;/script&gt;'
    );
    const sentMessages: Array<Record<string, unknown>> = [];
    let verifyCalled = false;

    const mockTransporter = {
      async sendMail(options: Record<string, unknown>) {
        sentMessages.push(options);
        return { messageId: 'msg-1' };
      },
      async verify() {
        verifyCalled = true;
        return true;
      },
    };

    const adapter = new SmtpEmailAdapter({
      from: 'Auth <noreply@example.com>',
      transporter: mockTransporter as never,
      mailOptions: { replyTo: 'support@example.com' },
    });

    const xssUrl = 'https://app.example.com/magic?next=" onclick="alert(1)"&a=<b>';
    await adapter.sendVerificationEmail('alice@example.com', xssUrl);
    await adapter.sendPasswordResetEmail('alice@example.com', xssUrl);
    await adapter.sendMagicLinkEmail('alice@example.com', xssUrl);
    await adapter.sendOtpEmail('alice@example.com', '<img src=x onerror=alert(1)>');
    await adapter.verify();

    assert.equal(verifyCalled, true);
    assert.equal(sentMessages.length, 4);
    for (const msg of sentMessages) {
      assert.equal(msg.from, 'Auth <noreply@example.com>');
      assert.equal(msg.to, 'alice@example.com');
      assert.equal(msg.replyTo, 'support@example.com');
      const html = String(msg.html);
      assert.equal(html.includes('<img'), false);
      assert.equal(html.includes('<b>'), false);
      assert.equal(html.includes('" onclick="'), false);
      assert.equal(html.includes('&lt;'), true);
    }

    assert.throws(
      () => new SmtpEmailAdapter({ from: '' } as never),
      /from is required/i
    );
    assert.throws(
      () => new SmtpEmailAdapter({ from: 'Auth <noreply@example.com>' }),
      /host is required/i
    );
  });
});
