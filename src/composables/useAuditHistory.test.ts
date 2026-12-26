import { nextTick } from "vue";
import { beforeEach, describe, expect, it } from "vitest";
import { HISTORY_KEY, MAX_HISTORY, useAuditHistory } from "./useAuditHistory";

beforeEach(() => localStorage.clear());

describe("useAuditHistory", () => {
  it("registra auditoria com contagem de severidades", () => {
    const h = useAuditHistory();
    h.record({ ecosystem: "npm", name: "lodash", version: "4.17.15" }, [{ id: "a", database_specific: { severity: "HIGH" } }]);
    expect(h.history.value[0]).toMatchObject({ name: "lodash", total: 1, counts: { HIGH: 1 } });
  });

  it("substitui auditoria repetida e coloca no topo", () => {
    const h = useAuditHistory();
    h.record({ ecosystem: "npm", name: "lodash", version: "4.17.15" }, []);
    h.record({ ecosystem: "PyPI", name: "django", version: "" }, []);
    h.record({ ecosystem: "npm", name: "Lodash", version: "4.17.15" }, []);
    expect(h.history.value).toHaveLength(2);
    expect(h.history.value[0].ecosystem).toBe("npm");
  });

  it("limita o tamanho do histórico", () => {
    const h = useAuditHistory();
    for (let i = 0; i < MAX_HISTORY + 5; i++) h.record({ ecosystem: "npm", name: "pkg" + i, version: "" }, []);
    expect(h.history.value).toHaveLength(MAX_HISTORY);
  });

  it("persiste, remove e limpa", async () => {
    const h = useAuditHistory();
    h.record({ ecosystem: "npm", name: "a", version: "" }, []);
    h.record({ ecosystem: "npm", name: "b", version: "" }, []);
    await nextTick();
    expect(JSON.parse(localStorage.getItem(HISTORY_KEY) ?? "[]")).toHaveLength(2);
    h.remove(h.history.value[0].id);
    expect(h.history.value.map((x) => x.name)).toEqual(["a"]);
    h.clear();
    expect(h.history.value).toEqual([]);
  });

  it("ignora conteúdo corrompido", () => {
    localStorage.setItem(HISTORY_KEY, "[[");
    expect(useAuditHistory().history.value).toEqual([]);
  });
});
