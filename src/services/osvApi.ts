import type { Ecosystem, OsvVulnerability, ScanQuery } from "../types/osv";

export const OSV_BASE = "https://api.osv.dev/v1";

export const ECOSYSTEMS: { value: Ecosystem; label: string; example: string }[] = [
  { value: "npm", label: "npm (JavaScript)", example: "lodash" },
  { value: "PyPI", label: "PyPI (Python)", example: "django" },
  { value: "Go", label: "Go", example: "github.com/gin-gonic/gin" },
  { value: "crates.io", label: "Crates.io (Rust)", example: "time" },
  { value: "Maven", label: "Maven (Java)", example: "org.apache.logging.log4j:log4j-core" },
  { value: "RubyGems", label: "RubyGems (Ruby)", example: "rails" },
  { value: "Packagist", label: "Packagist (PHP)", example: "laravel/framework" },
  { value: "NuGet", label: "NuGet (.NET)", example: "Newtonsoft.Json" },
];

export class ApiError extends Error {
  readonly status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function parseJson<T>(response: Response): Promise<T> {
  try {
    return (await response.json()) as T;
  } catch {
    throw new ApiError("A resposta do OSV.dev não é um JSON válido.");
  }
}

function networkError(err: unknown): never {
  if (err instanceof DOMException && err.name === "AbortError") throw err;
  throw new ApiError("Sem conexão com o OSV.dev. Verifique sua internet e tente novamente.");
}

export function buildQueryBody(query: ScanQuery): Record<string, unknown> {
  const body: Record<string, unknown> = {
    package: { name: query.name.trim(), ecosystem: query.ecosystem },
  };
  if (query.version.trim()) body.version = query.version.trim();
  return body;
}

export async function queryVulnerabilities(query: ScanQuery, signal?: AbortSignal): Promise<OsvVulnerability[]> {
  let response: Response;
  try {
    response = await fetch(`${OSV_BASE}/query`, {
      method: "POST",
      signal,
      headers: { "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify(buildQueryBody(query)),
    });
  } catch (err) {
    networkError(err);
  }
  if (response.status === 400) {
    const body = await response.json().catch(() => null) as { message?: string } | null;
    throw new ApiError(body?.message ? `Consulta inválida: ${body.message}` : "Consulta inválida. Confira o pacote e a versão.", 400);
  }
  if (!response.ok) throw new ApiError(`Erro ${response.status} ao consultar o OSV.dev.`, response.status);
  const data = await parseJson<{ vulns?: OsvVulnerability[]; next_page_token?: string }>(response);
  const vulns = Array.isArray(data?.vulns) ? data.vulns : [];

  // Segue a paginação (limite de segurança de 5 páginas).
  let token = data?.next_page_token;
  let pages = 1;
  while (token && pages < 5) {
    let next: Response;
    try {
      next = await fetch(`${OSV_BASE}/query`, {
        method: "POST",
        signal,
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({ ...buildQueryBody(query), page_token: token }),
      });
    } catch (err) {
      networkError(err);
    }
    if (!next.ok) break;
    const page = await parseJson<{ vulns?: OsvVulnerability[]; next_page_token?: string }>(next);
    vulns.push(...(page.vulns ?? []));
    token = page.next_page_token;
    pages++;
  }
  return vulns;
}

export async function fetchVulnerability(id: string, signal?: AbortSignal): Promise<OsvVulnerability> {
  let response: Response;
  try {
    response = await fetch(`${OSV_BASE}/vulns/${encodeURIComponent(id.trim())}`, { signal, headers: { Accept: "application/json" } });
  } catch (err) {
    networkError(err);
  }
  if (response.status === 404) throw new ApiError(`Nenhuma vulnerabilidade encontrada com o ID ${id}.`, 404);
  if (!response.ok) throw new ApiError(`Erro ${response.status} ao consultar o OSV.dev.`, response.status);
  return parseJson<OsvVulnerability>(response);
}

const ID_PATTERN = /^(CVE-\d{4}-\d{4,}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z]+-\d{4}-\d+|[A-Z][A-Z0-9]*-\d[\w.-]*)$/i;

export function looksLikeVulnId(value: string): boolean {
  return ID_PATTERN.test(value.trim());
}
