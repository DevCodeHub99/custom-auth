// Core interfaces
export * from './interfaces';

// Error classes — import first so downstream packages can use typed errors
export * from './errors';

// Session management
export * from './session';

// Auth flows (register, login, MFA, magic link, password reset, OAuth)
export * from './flows';

// Config resolution
export * from './config';

// HTTP request handler + createAuth factories + Node/Express adapters
export * from './handlers';

// Built-in plugins
export * from './plugins';

// Utilities
export * from './utils/crypto';

// Security
export * from './security/rate-limit';

// RBAC
export * from './rbac';

// OAuth providers + factories
export * from './providers';

// Built-in dev/test adapters
export * from './adapters';

// Config diagnostics
export * from './diagnostics';
