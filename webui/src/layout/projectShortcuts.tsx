import {
  createContext,
  type ReactNode,
  useContext,
  useMemo,
  useState,
  useSyncExternalStore,
} from "react";

type List = "favorites" | "recent";
type Lists = Record<List, readonly string[]>;
const recentLimit = 5;
const empty: Lists = { favorites: [], recent: [] };
const projectName =
  /^(?!0$)[a-zA-Z0-9+-][a-zA-Z0-9_.+-]*(?::[a-zA-Z0-9+-][a-zA-Z0-9_.+-]*)*$/;

function isProjectName(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length <= 200 &&
    value.trim() === value &&
    projectName.test(value)
  );
}

function parseList(raw: string | null, list: List): readonly string[] {
  if (raw === null) return empty[list];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return empty[list];
    const names = new Set<string>();
    for (const name of parsed) {
      if (isProjectName(name)) names.add(name);
      if (list === "recent" && names.size === recentLimit) break;
    }
    return [...names];
  } catch {
    return empty[list];
  }
}

function createStore(identity: string | undefined) {
  const key = (list: List) => `obsr:project-shortcuts:${identity}:${list}`;
  let snapshot = empty;
  const unsaved = new Set<List>();
  const listeners = new Set<() => void>();

  function replace(list: List, names: readonly string[]) {
    const previous = snapshot[list];
    if (
      previous.length === names.length &&
      previous.every((name, index) => name === names[index])
    ) {
      return;
    }
    snapshot = { ...snapshot, [list]: names };
    for (const notify of listeners) notify();
  }

  function read(list: List, event?: StorageEvent) {
    try {
      return parseList(window.localStorage.getItem(key(list)), list);
    } catch {
      return event ? parseList(event.newValue, list) : snapshot[list];
    }
  }

  function onStorage(event: StorageEvent) {
    try {
      if (event.storageArea !== window.localStorage) return;
    } catch {
      return;
    }
    for (const list of ["favorites", "recent"] as const) {
      if (event.key === null || event.key === key(list)) {
        unsaved.delete(list);
        replace(list, read(list, event));
      }
    }
  }

  function update(
    list: List,
    project: string,
    change: (names: readonly string[]) => readonly string[],
  ) {
    if (identity === undefined || !isProjectName(project)) return;
    // Another tab may have written since the last storage event was delivered.
    const before = unsaved.has(list) ? snapshot[list] : read(list);
    const after = change(before);
    if (after !== before) {
      try {
        window.localStorage.setItem(key(list), JSON.stringify(after));
        unsaved.delete(list);
      } catch {
        unsaved.add(list);
      }
    }
    replace(list, after);
  }

  return {
    identity,
    getSnapshot: () => snapshot,
    listenForShortcutChanges(notify: () => void) {
      if (identity === undefined) return () => {};
      listeners.add(notify);
      if (listeners.size === 1) window.addEventListener("storage", onStorage);
      for (const list of ["favorites", "recent"] as const) {
        if (!unsaved.has(list)) replace(list, read(list));
      }
      return () => {
        listeners.delete(notify);
        if (!listeners.size) window.removeEventListener("storage", onStorage);
      };
    },
    toggleFavorite(project: string) {
      update("favorites", project, (names) =>
        names.includes(project)
          ? names.filter((name) => name !== project)
          : [...names, project],
      );
    },
    removeFavorite(project: string) {
      update("favorites", project, (names) =>
        names.includes(project)
          ? names.filter((name) => name !== project)
          : names,
      );
    },
    recordVisit(project: string) {
      update("recent", project, (names) =>
        names[0] === project
          ? names
          : [project, ...names.filter((name) => name !== project)].slice(
              0,
              recentLimit,
            ),
      );
    },
  };
}

type Store = ReturnType<typeof createStore>;
type Shortcuts = Lists &
  Pick<Store, "identity" | "toggleFavorite" | "removeFavorite" | "recordVisit">;
const ProjectShortcuts = createContext<Shortcuts | null>(null);
const unresolved = createStore(undefined);
const serverSnapshot = () => empty;

export function ProjectShortcutsProvider({
  identity,
  children,
}: {
  identity: string | undefined;
  children: ReactNode;
}) {
  const [stores] = useState(() => new Map<string, Store>());
  const store = useMemo(() => {
    if (identity === undefined) return unresolved;
    const previous = stores.get(identity);
    if (previous) return previous;
    const next = createStore(identity);
    stores.set(identity, next);
    return next;
  }, [identity, stores]);
  const lists = useSyncExternalStore(
    store.listenForShortcutChanges,
    store.getSnapshot,
    serverSnapshot,
  );
  const value = useMemo(
    () => ({
      ...lists,
      identity,
      toggleFavorite: store.toggleFavorite,
      removeFavorite: store.removeFavorite,
      recordVisit: store.recordVisit,
    }),
    [lists, identity, store],
  );
  return (
    <ProjectShortcuts.Provider value={value}>
      {children}
    </ProjectShortcuts.Provider>
  );
}

export function useProjectShortcuts() {
  const shortcuts = useContext(ProjectShortcuts);
  if (!shortcuts) {
    throw new Error("Project shortcuts require ProjectShortcutsProvider");
  }
  return shortcuts;
}
