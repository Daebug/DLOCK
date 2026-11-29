// The few Chrome extension APIs DLOCK's popup uses (instead of the large @types/chrome package).
// See https://developer.chrome.com/docs/extensions/reference/api

declare namespace chrome {
  namespace runtime {
    interface Port {
      postMessage(message: unknown): void;
      disconnect(): void;
      onMessage: { addListener(callback: (message: unknown) => void): void };
      onDisconnect: { addListener(callback: () => void): void };
    }
    function connectNative(application: string): Port;
    /** Set while an `onDisconnect` listener runs, e.g. "Specified native messaging host not found." */
    const lastError: { message?: string } | undefined;
  }

  namespace tabs {
    interface Tab {
      id?: number;
      url?: string;
    }
    function query(queryInfo: { active: boolean; currentWindow: boolean }): Promise<Tab[]>;
  }

  namespace scripting {
    function executeScript<Args extends unknown[], Result>(injection: {
      target: { tabId: number; frameIds?: number[] };
      func: (...args: Args) => Result;
      args?: Args;
    }): Promise<{ result?: Result }[]>;
  }

  namespace storage {
    namespace local {
      function get(key: string): Promise<Record<string, unknown>>;
      function set(items: Record<string, unknown>): Promise<void>;
    }
  }
}
