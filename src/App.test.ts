import { flushPromises, mount } from "@vue/test-utils";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App.vue";

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

const lodashVulns = [
  { id: "GHSA-crit", summary: "Prototype Pollution in lodash", aliases: ["CVE-2019-10744"], published: "2019-07-26T00:00:00Z", database_specific: { severity: "CRITICAL" }, affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.12" }] }] }] },
  { id: "GHSA-high", summary: "Command Injection in lodash", aliases: ["CVE-2021-23337"], published: "2021-02-15T00:00:00Z", database_specific: { severity: "HIGH" }, details: "Detalhes da injeção", affected: [{ package: { name: "lodash", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }] }] },
  { id: "GHSA-mod", summary: "ReDoS in lodash", published: "2022-01-06T00:00:00Z", database_specific: { severity: "MODERATE" } },
];

async function scan(wrapper: ReturnType<typeof mount>, name: string, version = "") {
  await wrapper.get('[data-testid="package-input"]').setValue(name);
  await wrapper.get('[data-testid="version-input"]').setValue(version);
  await wrapper.get('[data-testid="scan-form"]').trigger("submit");
  await flushPromises();
}

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe("App", () => {
  it("começa no estado inicial", () => {
    const wrapper = mount(App);
    expect(wrapper.find('[data-testid="idle-state"]').exists()).toBe(true);
    expect(wrapper.find('[data-testid="history-empty"]').exists()).toBe(true);
  });

  it("valida formulário vazio", async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal("fetch", fetchMock);
    const wrapper = mount(App);
    await wrapper.get('[data-testid="scan-form"]').trigger("submit");
    expect(wrapper.get('[data-testid="form-error"]').text()).toContain("Informe o nome");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("analisa um pacote, ordena por severidade e salva no histórico", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ vulns: lodashVulns })));
    const wrapper = mount(App);
    await scan(wrapper, "lodash", "4.17.15");
    expect(wrapper.get('[data-testid="result-title"]').text()).toBe("lodash@4.17.15 · npm");
    const ids = wrapper.findAll('[data-testid="vuln-card"] .vuln-id').map((a) => a.text());
    expect(ids).toEqual(["GHSA-crit", "GHSA-high", "GHSA-mod"]);
    expect(wrapper.get('[data-testid="result-summary"]').text()).toContain("3 vulnerabilidade(s)");
    expect(wrapper.get('[data-testid="history-list"]').text()).toContain("lodash@4.17.15");
  });

  it("filtra por severidade", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ vulns: lodashVulns })));
    const wrapper = mount(App);
    await scan(wrapper, "lodash", "4.17.15");
    await wrapper.get('[data-testid="filter-HIGH"]').trigger("click");
    expect(wrapper.findAll('[data-testid="vuln-card"]')).toHaveLength(1);
    expect(wrapper.get('[data-testid="vuln-card"]').text()).toContain("Command Injection");
    await wrapper.get('[data-testid="filter-HIGH"]').trigger("click");
    expect(wrapper.findAll('[data-testid="vuln-card"]')).toHaveLength(3);
  });

  it("expande detalhes da vulnerabilidade", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ vulns: lodashVulns })));
    const wrapper = mount(App);
    await scan(wrapper, "lodash");
    const card = wrapper.findAll('[data-testid="vuln-card"]')[1];
    await card.get('[data-testid="toggle-details"]').trigger("click");
    expect(card.get('[data-testid="vuln-details"]').text()).toContain("Detalhes da injeção");
  });

  it("mostra estado limpo quando não há vulnerabilidades", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({})));
    const wrapper = mount(App);
    await scan(wrapper, "vue", "3.5.48");
    expect(wrapper.get('[data-testid="clean-state"]').text()).toContain("Nenhuma vulnerabilidade conhecida");
    expect(wrapper.get('[data-testid="history-list"]').text()).toContain("sem falhas");
  });

  it("mostra erro e tenta novamente", async () => {
    const fetchMock = vi.fn().mockRejectedValueOnce(new TypeError("offline")).mockResolvedValueOnce(jsonResponse({ vulns: lodashVulns }));
    vi.stubGlobal("fetch", fetchMock);
    const wrapper = mount(App);
    await scan(wrapper, "lodash");
    expect(wrapper.get('[data-testid="error-state"]').text()).toContain("Sem conexão");
    await wrapper.get('[data-testid="error-state"] button').trigger("click");
    await flushPromises();
    expect(wrapper.findAll('[data-testid="vuln-card"]')).toHaveLength(3);
  });

  it("consulta diretamente por ID de vulnerabilidade", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ ...lodashVulns[1], id: "CVE-2021-23337" }));
    vi.stubGlobal("fetch", fetchMock);
    const wrapper = mount(App);
    await scan(wrapper, "CVE-2021-23337");
    expect(fetchMock.mock.calls[0][0]).toBe("https://api.osv.dev/v1/vulns/CVE-2021-23337");
    expect(wrapper.get('[data-testid="result-title"]').text()).toBe("Vulnerabilidade CVE-2021-23337");
    expect(wrapper.find('[data-testid="history-list"]').exists()).toBe(false);
  });

  it("reexecuta uma auditoria do histórico", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ vulns: lodashVulns }));
    vi.stubGlobal("fetch", fetchMock);
    const wrapper = mount(App);
    await scan(wrapper, "lodash", "4.17.15");
    await wrapper.get('[data-testid="ecosystem-select"]').setValue("PyPI");
    await wrapper.get('[data-testid="history-list"] .history-item').trigger("click");
    await flushPromises();
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(JSON.parse(fetchMock.mock.calls[1][1].body).package.ecosystem).toBe("npm");
    await wrapper.get('[data-testid="clear-history"]').trigger("click");
    expect(wrapper.find('[data-testid="history-empty"]').exists()).toBe(true);
  });
});
