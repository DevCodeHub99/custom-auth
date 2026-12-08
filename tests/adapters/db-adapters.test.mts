import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { MissingAdapterError, type UpdateUserInput } from '@custom-auth/core';
import {
  PrismaAdapter,
  type PrismaAuthenticatorRecord,
  type PrismaClientLike,
  type PrismaSessionRecord,
  type PrismaUserRecord,
  type PrismaVerificationTokenRecord,
} from '@custom-auth/prisma';
import { DrizzleAdapter } from '@custom-auth/drizzle';
import * as drizzleSchema from '@custom-auth/drizzle/schema';
import { MongooseAdapter, VerificationTokenSchema } from '@custom-auth/mongoose';

function createMockPrismaClient(): { client: PrismaClientLike; state: Record<string, unknown[]> } {
  const users: PrismaUserRecord[] = [];
  const sessions: PrismaSessionRecord[] = [];
  const tokens: PrismaVerificationTokenRecord[] = [];
  const authenticators: PrismaAuthenticatorRecord[] = [];

  const client: PrismaClientLike = {
    user: {
      async create({ data }) {
        const record: PrismaUserRecord = {
          id: `u_${users.length + 1}`,
          email: data.email,
          name: data.name ?? null,
          passwordHash: data.passwordHash ?? null,
          role: data.role ?? 'user',
          emailVerified: data.emailVerified ?? false,
          mfaEnabled: false,
          mfaSecret: null,
        };
        users.push(record);
        return record;
      },
      async findUnique({ where }) {
        return (
          users.find((u) =>
            'id' in where && where.id !== undefined
              ? u.id === where.id
              : 'email' in where
                ? u.email === where.email
                : false
          ) ?? null
        );
      },
      async update({ where, data }) {
        const idx = users.findIndex((u) =>
          'id' in where && where.id !== undefined
            ? u.id === where.id
            : 'email' in where
              ? u.email === where.email
              : false
        );
        if (idx === -1) {
          const err = new Error('Record to update not found.') as Error & { code?: string };
          err.code = 'P2025';
          throw err;
        }
        users[idx] = { ...users[idx], ...(data as UpdateUserInput) };
        return users[idx];
      },
      async delete({ where }) {
        const idx = users.findIndex((u) =>
          'id' in where && where.id !== undefined
            ? u.id === where.id
            : 'email' in where
              ? u.email === where.email
              : false
        );
        if (idx === -1) {
          const err = new Error('Record to delete not found.') as Error & { code?: string };
          err.code = 'P2025';
          throw err;
        }
        const [removed] = users.splice(idx, 1);
        return removed;
      },
    },
    session: {
      async create({ data }) {
        const record: PrismaSessionRecord = { id: `s_${sessions.length + 1}`, ...data };
        sessions.push(record);
        return record;
      },
      async findUnique({ where }) {
        return sessions.find((s) => s.id === where.id) ?? null;
      },
      async findMany({ where, orderBy, take }) {
        let rows = sessions.filter((s) => {
          if (s.userId !== where.userId) return false;
          if (where.expiresAt?.gte && s.expiresAt.getTime() < where.expiresAt.gte.getTime()) {
            return false;
          }
          return true;
        });
        if (orderBy?.expiresAt === 'desc') {
          rows = [...rows].sort((a, b) => b.expiresAt.getTime() - a.expiresAt.getTime());
        }
        return typeof take === 'number' ? rows.slice(0, take) : rows;
      },
      async deleteMany({ where }) {
        let count = 0;
        for (let i = sessions.length - 1; i >= 0; i--) {
          const s = sessions[i];
          const w = where as {
            id?: string;
            userId?: string;
            NOT?: { id: string };
            expiresAt?: { lt: Date };
          };
          const match =
            (w.id === undefined || s.id === w.id) &&
            (w.userId === undefined || s.userId === w.userId) &&
            (!w.NOT || s.id !== w.NOT.id) &&
            (!w.expiresAt?.lt || s.expiresAt.getTime() < w.expiresAt.lt.getTime());
          if (match) {
            sessions.splice(i, 1);
            count++;
          }
        }
        return { count };
      },
    },
    verificationToken: {
      async create({ data }) {
        const record: PrismaVerificationTokenRecord = { ...data };
        tokens.push(record);
        return record;
      },
      async findFirst({ where }) {
        return tokens.find((t) => t.token === where.token && t.type === where.type) ?? null;
      },
      async deleteMany({ where }) {
        let count = 0;
        for (let i = tokens.length - 1; i >= 0; i--) {
          const t = tokens[i];
          const match =
            (where.token === undefined || t.token === where.token) &&
            (where.type === undefined || t.type === where.type) &&
            (where.email === undefined || t.email === where.email) &&
            (!where.expiresAt?.lt || t.expiresAt.getTime() < where.expiresAt.lt.getTime());
          if (match) {
            tokens.splice(i, 1);
            count++;
          }
        }
        return { count };
      },
    },
    authenticator: {
      async create({ data }) {
        const record: PrismaAuthenticatorRecord = { ...data };
        authenticators.push(record);
        return record;
      },
      async findUnique({ where }) {
        return authenticators.find((a) => a.credentialID === where.credentialID) ?? null;
      },
      async findMany({ where, take }) {
        const rows = authenticators.filter((a) => a.userId === where.userId);
        return typeof take === 'number' ? rows.slice(0, take) : rows;
      },
      async updateMany({ where, data }) {
        let count = 0;
        for (const a of authenticators) {
          if (a.credentialID === where.credentialID && Number(a.counter) < where.counter.lt) {
            a.counter = data.counter;
            count++;
          }
        }
        return { count };
      },
      async deleteMany({ where }) {
        let count = 0;
        for (let i = authenticators.length - 1; i >= 0; i--) {
          const a = authenticators[i];
          const match =
            (where.credentialID === undefined || a.credentialID === where.credentialID) &&
            (where.userId === undefined || a.userId === where.userId);
          if (match) {
            authenticators.splice(i, 1);
            count++;
          }
        }
        return { count };
      },
    },
  };

  return { client, state: { users, sessions, tokens, authenticators } };
}

function createMockDrizzleDb() {
  const operations: Array<{ op: string; table: unknown; values?: unknown }> = [];
  const tables = new Map<unknown, Array<Record<string, unknown>>>([
    [drizzleSchema.usersTable, []],
    [drizzleSchema.sessionsTable, []],
    [drizzleSchema.verificationTokensTable, []],
    [drizzleSchema.authenticatorsTable, []],
  ]);

  const colNameToProp = new Map<string, string>();
  for (const tbl of [
    drizzleSchema.usersTable,
    drizzleSchema.sessionsTable,
    drizzleSchema.verificationTokensTable,
    drizzleSchema.authenticatorsTable,
  ]) {
    for (const [prop, col] of Object.entries(tbl)) {
      if (col && typeof col === 'object' && 'name' in col && typeof (col as { name: unknown }).name === 'string') {
        colNameToProp.set((col as { name: string }).name, prop);
      }
    }
  }

  let seq = 0;

  const toComparable = (val: unknown): number | string => {
    if (val instanceof Date) return val.getTime();
    if (typeof val === 'number') return val;
    if (typeof val === 'string') {
      const parsed = Date.parse(val);
      return Number.isNaN(parsed) ? val : parsed;
    }
    return String(val);
  };

  const evalSql = (cond: unknown, row: Record<string, unknown>): boolean => {
    if (!cond || typeof cond !== 'object') return true;
    const chunks = (cond as { queryChunks?: unknown[] }).queryChunks;
    if (!Array.isArray(chunks)) return true;

    const nestedSql = chunks.filter(
      (c) => c && typeof c === 'object' && 'queryChunks' in (c as Record<string, unknown>)
    );
    if (nestedSql.length > 0) {
      return nestedSql.every((sub) => evalSql(sub, row));
    }

    let colName: string | undefined;
    let op = '';
    let paramVal: unknown;
    let hasParam = false;

    for (const c of chunks) {
      if (!c || typeof c !== 'object') continue;
      const obj = c as { name?: unknown; value?: unknown };
      if (typeof obj.name === 'string') {
        colName = obj.name;
      } else if (Array.isArray(obj.value)) {
        op += obj.value.join('');
      } else if ('value' in obj) {
        paramVal = obj.value;
        hasParam = true;
      }
    }

    if (!colName || !hasParam) return true;
    const prop = colNameToProp.get(colName) ?? colName;
    const rowVal = row[prop];

    if (op.includes(' = ')) {
      if (rowVal instanceof Date && paramVal instanceof Date) {
        return rowVal.getTime() === paramVal.getTime();
      }
      return rowVal === paramVal;
    }
    if (op.includes(' <> ')) {
      return rowVal !== paramVal;
    }
    if (op.includes(' < ')) {
      return toComparable(rowVal) < toComparable(paramVal);
    }
    if (op.includes(' >= ')) {
      return toComparable(rowVal) >= toComparable(paramVal);
    }
    return true;
  };

  const getRows = (table: unknown) => tables.get(table) ?? [];

  const db = {
    tables,
    insert(table: unknown) {
      operations.push({ op: 'insert', table });
      let pendingValues: Record<string, unknown> = {};
      let committed = false;
      const commit = () => {
        if (committed) return [];
        committed = true;
        const rows = getRows(table);
        const record: Record<string, unknown> = { ...pendingValues };
        if ((table === drizzleSchema.usersTable || table === drizzleSchema.sessionsTable) && !record.id) {
          record.id = `${table === drizzleSchema.usersTable ? 'du' : 'ds'}_${++seq}`;
        }
        rows.push(record);
        return [record];
      };
      return {
        values(v: Record<string, unknown>) {
          pendingValues = { ...v };
          operations[operations.length - 1].values = pendingValues;
          return this;
        },
        async returning() {
          return commit();
        },
        then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
          return Promise.resolve(commit()).then(onFulfilled, onRejected);
        },
      };
    },
    select() {
      let targetTable: unknown = null;
      let condition: unknown = undefined;
      let limitCount: number | undefined;
      let sortDesc = false;

      const execute = (): Array<Record<string, unknown>> => {
        let rows = getRows(targetTable).filter((r) => evalSql(condition, r));
        if (sortDesc) {
          rows = [...rows].sort((a, b) => Number(toComparable(b.expiresAt)) - Number(toComparable(a.expiresAt)));
        }
        return typeof limitCount === 'number' ? rows.slice(0, limitCount) : rows;
      };

      const builder: Record<string, unknown> = {
        from(table: unknown) {
          targetTable = table;
          operations.push({ op: 'select', table });
          return builder;
        },
        where(cond: unknown) {
          condition = cond;
          return builder;
        },
        orderBy() {
          sortDesc = true;
          return builder;
        },
        limit(count: number) {
          limitCount = count;
          return Promise.resolve(execute());
        },
        then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
          return Promise.resolve(execute()).then(onFulfilled, onRejected);
        },
      };
      return builder;
    },
    update(table: unknown) {
      operations.push({ op: 'update', table });
      let setValues: Record<string, unknown> = {};
      let condition: unknown = undefined;

      const execute = (): Array<Record<string, unknown>> => {
        const rows = getRows(table);
        const updated: Array<Record<string, unknown>> = [];
        for (let i = 0; i < rows.length; i++) {
          if (evalSql(condition, rows[i])) {
            rows[i] = { ...rows[i], ...setValues };
            updated.push(rows[i]);
          }
        }
        return updated;
      };

      const builder: Record<string, unknown> = {
        set(v: Record<string, unknown>) {
          setValues = v;
          operations[operations.length - 1].values = v;
          return builder;
        },
        where(cond: unknown) {
          condition = cond;
          return builder;
        },
        returning() {
          return Promise.resolve(execute());
        },
        then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
          return Promise.resolve(execute()).then(onFulfilled, onRejected);
        },
      };
      return builder;
    },
    delete(table: unknown) {
      operations.push({ op: 'delete', table });
      let condition: unknown = undefined;

      const execute = (): Array<Record<string, unknown>> => {
        const rows = getRows(table);
        const removed: Array<Record<string, unknown>> = [];
        for (let i = rows.length - 1; i >= 0; i--) {
          if (evalSql(condition, rows[i])) {
            removed.push(rows[i]);
            rows.splice(i, 1);
          }
        }
        return removed;
      };

      const builder: Record<string, unknown> = {
        where(cond: unknown) {
          condition = cond;
          return builder;
        },
        returning() {
          return Promise.resolve(execute());
        },
        then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
          const removed = execute();
          return Promise.resolve({ rowCount: removed.length }).then(onFulfilled, onRejected);
        },
      };
      return builder;
    },
  };

  return { db, operations };
}

describe('Database adapters (Prisma, Drizzle, Mongoose)', () => {
  test('PrismaAdapter works with structural PrismaClientLike mock and schema includes composite PK + Authenticator', async () => {
    const schemaUrl = new URL('../../packages/adapters/prisma/prisma/schema.prisma', import.meta.url);
    const schemaText = await readFile(schemaUrl, 'utf8');
    assert.match(schemaText, /model Authenticator\s*\{/);
    assert.match(schemaText, /@@id\(\[token,\s*type\]\)/);
    assert.match(schemaText, /@@index\(\[email,\s*type\]\)/);

    const { client } = createMockPrismaClient();
    const adapter = new PrismaAdapter(client);

    const user = await adapter.createUser({ email: '  P@Example.COM ', name: 'P', role: 'user' });
    assert.equal(user.email, 'p@example.com');
    assert.equal((await adapter.getUserByEmail('P@EXAMPLE.COM'))?.id, user.id);
    assert.equal((await adapter.getUserById(user.id))?.email, 'p@example.com');
    const updated = await adapter.updateUser('p@example.com', { emailVerified: true });
    assert.equal(updated.emailVerified, true);
    await assert.rejects(() => adapter.updateUser('nonexistent-id', { name: 'X' }), /User not found/);

    const sess1 = await adapter.createSession(user.id, new Date(Date.now() + 60_000));
    const sess2 = await adapter.createSession(user.id, new Date(Date.now() + 120_000));
    await adapter.createSession(user.id, new Date(Date.now() - 10_000)); // expired
    assert.equal((await adapter.getSession(sess1.id))?.userId, user.id);
    const activeSessions = await adapter.listSessionsByUserId(user.id);
    assert.equal(activeSessions.length, 2);
    assert.equal(activeSessions[0].id, sess2.id);

    assert.equal(await adapter.deleteSessionByIdAndUserId(sess1.id, 'wrong-user'), false);
    assert.equal(await adapter.deleteSessionByIdAndUserId(sess1.id, user.id), true);
    assert.equal(await adapter.getSession(sess1.id), null);

    const sess3 = await adapter.createSession(user.id, new Date(Date.now() + 90_000));
    assert.equal(await adapter.deleteOtherSessionsByUserId(user.id, sess2.id), 2); // sess3 + expired
    assert.equal(await adapter.getSession(sess3.id), null);
    assert.ok(await adapter.getSession(sess2.id));
    await adapter.createSession(user.id, new Date(Date.now() - 10_000));
    assert.equal(await adapter.deleteExpiredSessions(new Date()), 1);

    await adapter.deleteSession(sess2.id);
    assert.equal(await adapter.getSession(sess2.id), null);

    await adapter.createVerificationToken({
      token: 'tok-p',
      email: 'P@Example.com',
      type: 'email-otp',
      expiresAt: new Date(Date.now() + 60_000),
    });
    await adapter.createVerificationToken({
      token: 'tok-p-exp',
      email: 'p@example.com',
      type: 'email-otp',
      expiresAt: new Date(Date.now() - 1_000),
    });
    assert.equal((await adapter.getVerificationToken('tok-p', 'email-otp'))?.email, 'p@example.com');
    assert.equal(await adapter.deleteExpiredVerificationTokens(new Date()), 1);
    await adapter.deleteVerificationToken('tok-p', 'email-otp');
    assert.equal(await adapter.getVerificationToken('tok-p', 'email-otp'), null);

    await adapter.createAuthenticator({
      credentialID: 'cred-p',
      credentialPublicKey: 'pk',
      counter: 2,
      userId: user.id,
      credentialDeviceType: 'multiDevice',
      credentialBackedUp: true,
    });
    assert.equal((await adapter.getAuthenticatorById('cred-p'))?.counter, 2);
    assert.equal((await adapter.listAuthenticatorsByUserId(user.id)).length, 1);
    await adapter.updateAuthenticatorCounter('cred-p', 5);
    assert.equal((await adapter.getAuthenticatorById('cred-p'))?.counter, 5);
    assert.equal(await adapter.deleteAuthenticator('cred-p', 'wrong-user'), false);
    assert.equal(await adapter.deleteAuthenticator('cred-p', user.id), true);
    assert.equal(await adapter.getAuthenticatorById('cred-p'), null);

    await adapter.createSession(user.id, new Date(Date.now() + 60_000));
    await adapter.deleteUser(user.id);
    assert.equal(await adapter.getUserById(user.id), null);
    assert.deepEqual(await adapter.listSessionsByUserId(user.id), []);

    // Optional authenticator delegate missing -> MissingAdapterError
    const noAuthClient: PrismaClientLike = {
      user: client.user,
      session: client.session,
      verificationToken: client.verificationToken,
    };
    const noAuthAdapter = new PrismaAdapter(noAuthClient);
    await assert.rejects(() => noAuthAdapter.getAuthenticatorById('cred-p'), MissingAdapterError);
  });

  test('DrizzleAdapter exports schema with composite verificationTokens PK, guards missing optional tables with MissingAdapterError, and executes query builder + cleanup calls', async () => {
    assert.ok(drizzleSchema.usersTable);
    assert.ok(drizzleSchema.sessionsTable);
    assert.ok(drizzleSchema.verificationTokensTable);
    assert.ok(drizzleSchema.authenticatorsTable);

    const drizzleSchemaSrc = await readFile(
      new URL('../../packages/adapters/drizzle/src/schema.ts', import.meta.url),
      'utf8'
    );
    assert.match(drizzleSchemaSrc, /primaryKey\(/);
    assert.match(drizzleSchemaSrc, /auth_verification_tokens_email_type_idx/);

    const { db, operations } = createMockDrizzleDb();
    const minimalAdapter = new DrizzleAdapter({
      db: db as never,
      usersTable: drizzleSchema.usersTable,
    });
    await assert.rejects(() => minimalAdapter.createSession('u1', new Date()), MissingAdapterError);
    await assert.rejects(
      () => minimalAdapter.getVerificationToken('tok', 'magic-link'),
      MissingAdapterError
    );
    await assert.rejects(
      () => minimalAdapter.getAuthenticatorById('cred'),
      MissingAdapterError
    );

    const fullAdapter = new DrizzleAdapter({
      db: db as never,
      usersTable: drizzleSchema.usersTable,
      sessionsTable: drizzleSchema.sessionsTable,
      verificationTokensTable: drizzleSchema.verificationTokensTable,
      authenticatorsTable: drizzleSchema.authenticatorsTable,
    });

    const created = await fullAdapter.createUser({ email: '  D@Example.COM ' });
    assert.equal(created.email, 'd@example.com');
    assert.equal(created.name, undefined);
    const fetchedByEmail = await fullAdapter.getUserByEmail('D@EXAMPLE.COM');
    assert.equal(fetchedByEmail?.id, created.id);
    const fetchedById = await fullAdapter.getUserById(created.id);
    assert.equal(fetchedById?.email, 'd@example.com');
    const updatedUser = await fullAdapter.updateUser(created.id, { name: 'Drizzle', emailVerified: true });
    assert.equal(updatedUser.name, 'Drizzle');
    assert.equal(updatedUser.emailVerified, true);

    // Sessions CRUD & filtering
    const s1 = await fullAdapter.createSession(created.id, new Date(Date.now() + 60_000));
    const s2 = await fullAdapter.createSession(created.id, new Date(Date.now() + 120_000));
    await fullAdapter.createSession(created.id, new Date(Date.now() - 10_000)); // expired
    assert.equal((await fullAdapter.getSession(s1.id))?.userId, created.id);
    const active = await fullAdapter.listSessionsByUserId(created.id);
    assert.equal(active.length, 2);
    assert.equal(active[0].id, s2.id);

    assert.equal(await fullAdapter.deleteSessionByIdAndUserId(s1.id, 'other-user'), false);
    assert.equal(await fullAdapter.deleteSessionByIdAndUserId(s1.id, created.id), true);
    assert.equal(await fullAdapter.getSession(s1.id), null);

    const s3 = await fullAdapter.createSession(created.id, new Date(Date.now() + 90_000));
    assert.equal(await fullAdapter.deleteOtherSessionsByUserId(created.id, s2.id), 2); // s3 + expired
    assert.equal(await fullAdapter.getSession(s3.id), null);
    assert.ok(await fullAdapter.getSession(s2.id));
    await fullAdapter.createSession(created.id, new Date(Date.now() - 10_000));
    assert.equal(await fullAdapter.deleteExpiredSessions(new Date()), 1);

    await fullAdapter.deleteSession(s2.id);
    assert.equal(await fullAdapter.getSession(s2.id), null);

    await fullAdapter.createSession(created.id, new Date(Date.now() + 60_000));
    await fullAdapter.deleteSessionsByUserId(created.id);
    assert.deepEqual(await fullAdapter.listSessionsByUserId(created.id), []);

    // SQLite date coercion (ISO string / epoch ms stored in DB row)
    db.tables.get(drizzleSchema.sessionsTable)!.push({
      id: 'ds_sqlite',
      userId: created.id,
      expiresAt: '2031-01-01T00:00:00.000Z',
    });
    const coercedSession = await fullAdapter.getSession('ds_sqlite');
    assert.ok(coercedSession?.expiresAt instanceof Date);
    assert.equal(coercedSession?.expiresAt.toISOString(), '2031-01-01T00:00:00.000Z');

    // Verification tokens CRUD
    await fullAdapter.createVerificationToken({
      token: 'dtok-1',
      email: 'D@Example.COM',
      type: 'email-verify',
      expiresAt: new Date(Date.now() + 60_000),
    });
    await fullAdapter.createVerificationToken({
      token: 'dtok-exp',
      email: 'd@example.com',
      type: 'email-verify',
      expiresAt: new Date(Date.now() - 1_000),
    });
    assert.equal((await fullAdapter.getVerificationToken('dtok-1', 'email-verify'))?.email, 'd@example.com');
    await fullAdapter.deleteExpiredVerificationTokens(new Date());
    assert.equal(await fullAdapter.getVerificationToken('dtok-exp', 'email-verify'), null);
    await fullAdapter.deleteVerificationToken('dtok-1', 'email-verify');
    assert.equal(await fullAdapter.getVerificationToken('dtok-1', 'email-verify'), null);

    // Authenticators CRUD
    await fullAdapter.createAuthenticator({
      credentialID: 'dcred-1',
      credentialPublicKey: 'dpk-1',
      counter: 3,
      userId: created.id,
      credentialDeviceType: 'singleDevice',
      credentialBackedUp: false,
    });
    assert.equal((await fullAdapter.getAuthenticatorById('dcred-1'))?.counter, 3);
    assert.equal((await fullAdapter.listAuthenticatorsByUserId(created.id)).length, 1);
    await fullAdapter.updateAuthenticatorCounter('dcred-1', 2); // lower counter ignored
    assert.equal((await fullAdapter.getAuthenticatorById('dcred-1'))?.counter, 3);
    await fullAdapter.updateAuthenticatorCounter('dcred-1', 7);
    assert.equal((await fullAdapter.getAuthenticatorById('dcred-1'))?.counter, 7);
    assert.equal(await fullAdapter.deleteAuthenticator('dcred-1', 'wrong-user'), false);
    assert.equal(await fullAdapter.deleteAuthenticator('dcred-1', created.id), true);
    assert.equal(await fullAdapter.getAuthenticatorById('dcred-1'), null);

    // Cascade deleteUser
    await fullAdapter.createSession(created.id, new Date(Date.now() + 60_000));
    await fullAdapter.createVerificationToken({
      token: 'dtok-2',
      email: 'd@example.com',
      type: 'magic-link',
      expiresAt: new Date(Date.now() + 60_000),
    });
    await fullAdapter.deleteUser(created.id);
    assert.equal(await fullAdapter.getUserById(created.id), null);
    assert.deepEqual(await fullAdapter.listSessionsByUserId(created.id), []);
    assert.equal(await fullAdapter.getVerificationToken('dtok-2', 'magic-link'), null);

    await assert.rejects(() => fullAdapter.updateUser('missing', { name: 'X' }), /User not found/);
    assert.ok(operations.some((op) => op.op === 'delete'));
  });

  test('MongooseAdapter guards invalid ObjectIds safely, maps documents cleanly, and configures compound VerificationToken index', async () => {
    // VerificationTokenSchema must NOT have single-field unique index on token alone,
    // and MUST have compound unique index { token: 1, type: 1 }
    const tokenPath = VerificationTokenSchema.path('token') as { options?: { unique?: boolean } };
    assert.notEqual(tokenPath.options?.unique, true);
    const indexes = VerificationTokenSchema.indexes();
    assert.ok(
      indexes.some(([fields, opts]) => fields.token === 1 && fields.type === 1 && opts?.unique === true),
      'Expected compound unique index { token: 1, type: 1 } on VerificationTokenSchema'
    );

    const validUserId = '507f1f77bcf86cd799439011';
    const validSessionId = '507f1f77bcf86cd799439022';
    const validSessionId2 = '507f1f77bcf86cd799439033';
    let dbCalled = false;
    const recordedUpdates: Array<{ filter: unknown; update: unknown }> = [];
    const recordedDeletes: Array<{ model: string; filter: unknown }> = [];

    const UserModel = {
      async create(doc: Record<string, unknown>) {
        return { _id: { toString: () => validUserId }, role: 'user', emailVerified: false, ...doc };
      },
      async findOne(filter: Record<string, unknown>) {
        return filter.email === 'm@example.com'
          ? { _id: { toString: () => validUserId }, email: 'm@example.com', role: 'user' }
          : null;
      },
      async findById(id: string) {
        dbCalled = true;
        return id === validUserId
          ? { _id: { toString: () => validUserId }, email: 'm@example.com', role: 'user' }
          : null;
      },
      async findOneAndUpdate(filter: unknown, update: unknown) {
        recordedUpdates.push({ filter, update });
        return { _id: { toString: () => validUserId }, email: 'm@example.com', role: 'user', name: 'ByEmail' };
      },
      async findByIdAndUpdate(id: string, update: unknown) {
        dbCalled = true;
        recordedUpdates.push({ filter: id, update });
        return { _id: { toString: () => validUserId }, email: 'm@example.com', role: 'user', name: 'ById' };
      },
      async deleteOne(filter: Record<string, unknown>) {
        dbCalled = true;
        recordedDeletes.push({ model: 'user', filter });
        return { deletedCount: 1 };
      },
    };

    const SessionModel = {
      async create(doc: Record<string, unknown>) {
        return { _id: { toString: () => validSessionId }, ...doc };
      },
      async findById(id: string) {
        dbCalled = true;
        return id === validSessionId
          ? {
              _id: { toString: () => validSessionId },
              userId: { toString: () => validUserId },
              expiresAt: new Date('2030-01-01T00:00:00.000Z'),
            }
          : null;
      },
      find(filter: Record<string, unknown>) {
        dbCalled = true;
        const rows =
          filter.userId === validUserId
            ? [
                {
                  _id: { toString: () => validSessionId },
                  userId: { toString: () => validUserId },
                  expiresAt: new Date('2030-01-01T00:00:00.000Z'),
                },
              ]
            : [];
        const query = {
          sort() {
            return query;
          },
          async limit() {
            return rows;
          },
          then(onFulfilled: (v: unknown) => unknown, onRejected?: (e: unknown) => unknown) {
            return Promise.resolve(rows).then(onFulfilled, onRejected);
          },
        };
        return query;
      },
      async findByIdAndDelete() {
        dbCalled = true;
      },
      async deleteOne(filter: Record<string, unknown>) {
        dbCalled = true;
        recordedDeletes.push({ model: 'session', filter });
        return { deletedCount: 1 };
      },
      async deleteMany(filter: Record<string, unknown>) {
        dbCalled = true;
        recordedDeletes.push({ model: 'session', filter });
        return { deletedCount: 2 };
      },
    };

    const VerificationTokenModel = {
      async create() {},
      async findOne() {
        return null;
      },
      async deleteMany(filter: Record<string, unknown>) {
        recordedDeletes.push({ model: 'verificationToken', filter });
        return { deletedCount: 1 };
      },
    };

    const AuthenticatorModel = {
      async create() {},
      async findOne() {
        return null;
      },
      find() {
        dbCalled = true;
        return [];
      },
      async updateOne() {},
      async deleteOne(filter: Record<string, unknown>) {
        dbCalled = true;
        recordedDeletes.push({ model: 'authenticator', filter });
        return { deletedCount: 1 };
      },
      async deleteMany(filter: Record<string, unknown>) {
        dbCalled = true;
        recordedDeletes.push({ model: 'authenticator', filter });
        return { deletedCount: 1 };
      },
    };

    const adapter = new MongooseAdapter({
      UserModel: UserModel as never,
      SessionModel: SessionModel as never,
      VerificationTokenModel: VerificationTokenModel as never,
      AuthenticatorModel: AuthenticatorModel as never,
    });

    // Invalid ObjectIds should short-circuit without crashing or calling Mongoose query methods
    assert.equal(await adapter.getUserById('not-an-object-id'), null);
    assert.equal(await adapter.getSession('not-an-object-id'), null);
    assert.deepEqual(await adapter.listSessionsByUserId('not-an-object-id'), []);
    await adapter.deleteSession('not-an-object-id');
    assert.equal(await adapter.deleteSessionByIdAndUserId('not-an-object-id', validUserId), false);
    assert.equal(await adapter.deleteSessionByIdAndUserId(validSessionId, 'not-an-object-id'), false);
    await adapter.deleteSessionsByUserId('not-an-object-id');
    assert.equal(await adapter.deleteOtherSessionsByUserId('not-an-object-id', validSessionId), 0);
    await adapter.deleteUser('not-an-object-id');
    assert.equal(await adapter.deleteAuthenticator('cred-1', 'not-an-object-id'), false);
    assert.deepEqual(await adapter.listAuthenticatorsByUserId('not-an-object-id'), []);
    assert.equal(dbCalled, false, 'Invalid ObjectId should not hit Mongoose query');

    await assert.rejects(() => adapter.updateUser('bad-object-id', { name: 'X' }), /User not found/);
    await assert.rejects(() => adapter.createSession('bad-object-id', new Date()), /invalid userId ObjectId/i);

    // Case-insensitive email lookup & $unset mfaSecret: null
    assert.equal((await adapter.getUserByEmail('  M@Example.COM '))?.id, validUserId);
    await adapter.updateUser(validUserId, { mfaSecret: null, name: 'ClearedMfa' });
    const lastUpdate = recordedUpdates[recordedUpdates.length - 1];
    assert.deepEqual(lastUpdate.update, { $set: { name: 'ClearedMfa' }, $unset: { mfaSecret: 1 } });

    // Valid ObjectIds work and map properly
    const user = await adapter.getUserById(validUserId);
    assert.equal(user?.id, validUserId);
    const session = await adapter.getSession(validSessionId);
    assert.equal(session?.id, validSessionId);
    assert.equal(session?.userId, validUserId);

    const listedSessions = await adapter.listSessionsByUserId(validUserId);
    assert.equal(listedSessions.length, 1);
    assert.equal(await adapter.deleteSessionByIdAndUserId(validSessionId, validUserId), true);

    // $ne guard: valid keepSessionId includes _id: { $ne: keepSessionId }; invalid keepSessionId omits $ne
    await adapter.deleteOtherSessionsByUserId(validUserId, validSessionId2);
    assert.deepEqual(recordedDeletes[recordedDeletes.length - 1].filter, {
      userId: validUserId,
      _id: { $ne: validSessionId2 },
    });
    await adapter.deleteOtherSessionsByUserId(validUserId, 'invalid-keep-id');
    assert.deepEqual(recordedDeletes[recordedDeletes.length - 1].filter, { userId: validUserId });

    assert.equal(await adapter.deleteExpiredSessions(new Date()), 2);
    assert.equal(await adapter.deleteExpiredVerificationTokens(new Date()), 1);
    assert.equal(await adapter.deleteAuthenticator('cred-m', validUserId), true);

    await adapter.deleteUser(validUserId);
    assert.ok(recordedDeletes.some((d) => d.model === 'user' && (d.filter as { _id?: string })._id === validUserId));
    assert.ok(recordedDeletes.some((d) => d.model === 'verificationToken'));
  });
});
