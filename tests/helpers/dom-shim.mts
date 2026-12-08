import type { ReactElement } from 'react';
import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';

class MiniNode {
  nodeType: number;
  nodeName: string;
  tagName: string;
  ownerDocument: MiniDocument;
  parentNode: MiniNode | null = null;
  childNodes: MiniNode[] = [];
  textContent = '';
  data = '';
  style: Record<string, string> = {};

  constructor(nodeType: number, nodeName: string, ownerDocument: MiniDocument) {
    this.nodeType = nodeType;
    this.nodeName = nodeName;
    this.tagName = nodeName;
    this.ownerDocument = ownerDocument;
  }

  get firstChild(): MiniNode | null {
    return this.childNodes[0] ?? null;
  }

  get lastChild(): MiniNode | null {
    return this.childNodes[this.childNodes.length - 1] ?? null;
  }

  get nextSibling(): MiniNode | null {
    if (!this.parentNode) return null;
    const idx = this.parentNode.childNodes.indexOf(this);
    return idx >= 0 ? (this.parentNode.childNodes[idx + 1] ?? null) : null;
  }

  appendChild(child: MiniNode): MiniNode {
    if (child.parentNode) child.parentNode.removeChild(child);
    child.parentNode = this;
    this.childNodes.push(child);
    return child;
  }

  insertBefore(child: MiniNode, ref: MiniNode | null): MiniNode {
    if (!ref) return this.appendChild(child);
    if (child.parentNode) child.parentNode.removeChild(child);
    const idx = this.childNodes.indexOf(ref);
    child.parentNode = this;
    if (idx >= 0) this.childNodes.splice(idx, 0, child);
    else this.childNodes.push(child);
    return child;
  }

  removeChild(child: MiniNode): MiniNode {
    const idx = this.childNodes.indexOf(child);
    if (idx >= 0) {
      this.childNodes.splice(idx, 1);
      child.parentNode = null;
    }
    return child;
  }

  addEventListener(): void {}
  removeEventListener(): void {}
  setAttribute(): void {}
  removeAttribute(): void {}
  hasChildNodes(): boolean {
    return this.childNodes.length > 0;
  }
}

class MiniIFrameElement extends MiniNode {}

interface MiniDocument {
  nodeType: number;
  defaultView: unknown;
  activeElement: MiniNode | null;
  documentElement: MiniNode;
  body: MiniNode;
  createElement(tag: string): MiniNode;
  createElementNS(ns: string, tag: string): MiniNode;
  createTextNode(text: string): MiniNode;
  createComment(text: string): MiniNode;
  addEventListener(): void;
  removeEventListener(): void;
}

export interface StorageMock extends Storage {
  readonly calls: Array<{ op: 'get' | 'set' | 'remove' | 'clear'; key?: string; value?: string }>;
}

export function createStorageMock(): StorageMock {
  const map = new Map<string, string>();
  const calls: StorageMock['calls'] = [];
  return {
    get calls() {
      return calls;
    },
    get length() {
      return map.size;
    },
    key(index: number) {
      return Array.from(map.keys())[index] ?? null;
    },
    getItem(key: string) {
      calls.push({ op: 'get', key });
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string) {
      calls.push({ op: 'set', key, value: String(value) });
      map.set(key, String(value));
    },
    removeItem(key: string) {
      calls.push({ op: 'remove', key });
      map.delete(key);
    },
    clear() {
      calls.push({ op: 'clear' });
      map.clear();
    },
  };
}

export interface DomEnvironment {
  doc: MiniDocument;
  storage: StorageMock;
  render(element: ReactElement): Promise<void>;
  unmount(): Promise<void>;
  restore(): void;
}

/**
 * Installs a lightweight DOM + localStorage shim on globalThis so React 19
 * createRoot + useEffect + act run deterministically in Node without jsdom.
 */
export function installDomEnvironment(): DomEnvironment {
  const g = globalThis as Record<string, unknown>;
  const savedKeys = [
    'IS_REACT_ACT_ENVIRONMENT',
    'window',
    'document',
    'Element',
    'HTMLElement',
    'SVGElement',
    'HTMLIFrameElement',
    'Node',
    'localStorage',
    'atob',
    'btoa',
  ] as const;

  const previous = new Map<string, PropertyDescriptor | undefined>();
  for (const key of savedKeys) {
    previous.set(key, Object.getOwnPropertyDescriptor(g, key));
  }

  const doc = {
    nodeType: 9,
    defaultView: globalThis,
    activeElement: null,
    createElement(tag: string) {
      return new MiniNode(1, tag.toUpperCase(), doc);
    },
    createElementNS(_ns: string, tag: string) {
      return new MiniNode(1, tag.toUpperCase(), doc);
    },
    createTextNode(text: string) {
      const n = new MiniNode(3, '#text', doc);
      n.data = text;
      n.textContent = text;
      return n;
    },
    createComment(text: string) {
      const n = new MiniNode(8, '#comment', doc);
      n.data = text;
      return n;
    },
    addEventListener() {},
    removeEventListener() {},
  } as unknown as MiniDocument;

  doc.documentElement = new MiniNode(1, 'HTML', doc);
  doc.body = new MiniNode(1, 'BODY', doc);
  doc.documentElement.appendChild(doc.body);
  doc.activeElement = doc.body;

  const storage = createStorageMock();

  g.IS_REACT_ACT_ENVIRONMENT = true;
  g.window = globalThis;
  g.document = doc;
  g.Element = MiniNode;
  g.HTMLElement = MiniNode;
  g.SVGElement = MiniNode;
  g.HTMLIFrameElement = MiniIFrameElement;
  g.Node = MiniNode;
  Object.defineProperty(g, 'localStorage', {
    value: storage,
    writable: true,
    configurable: true,
    enumerable: true,
  });
  if (!g.atob) {
    g.atob = (b64: string) => Buffer.from(b64, 'base64').toString('binary');
  }
  if (!g.btoa) {
    g.btoa = (bin: string) => Buffer.from(bin, 'binary').toString('base64');
  }

  const container = doc.createElement('div');
  doc.body.appendChild(container);
  let root: Root | null = null;

  return {
    doc,
    storage,
    async render(element: ReactElement) {
      await act(async () => {
        if (!root) {
          root = createRoot(container as unknown as Element);
        }
        root.render(element);
      });
    },
    async unmount() {
      if (root) {
        const current = root;
        root = null;
        await act(async () => {
          current.unmount();
        });
      }
    },
    restore() {
      for (const [key, descriptor] of previous.entries()) {
        if (descriptor) {
          Object.defineProperty(g, key, descriptor);
        } else {
          delete g[key];
        }
      }
    },
  };
}
