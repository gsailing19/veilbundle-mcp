export const PACKAGE_NAME: "veilbundle-mcp";
export const VERSION: "0.1.0";
export const MAX_INPUT_BYTES: number;
export const EVIDENCE_LIMIT_CHARS: number;

export const MOBILE_COMPANION_URL: string;
export interface MobileCompanion {
  product: string;
  platform: string;
  appStoreId: string;
  iapProductId?: string;
  priceUsd: number;
  priceDisplay: string;
  url: string;
  summary: string;
  disclosure: string;
  optional?: boolean;
  offlineToolsUnaffected?: boolean;
}
export const MOBILE_COMPANION: Readonly<MobileCompanion>;
export function getMobileCompanion(): MobileCompanion;
export function buildCompanionBlock(): MobileCompanion;
export function formatCompanionHint(): string;
export function companionHintsEnabled(env?: Record<string, string | undefined>): boolean;
export function shouldShowCliCompanion(options?: {
  argv?: string[];
  env?: Record<string, string | undefined>;
  stdoutIsTTY?: boolean;
  stderrIsTTY?: boolean;
}): boolean;

export const SANITIZER_LAYERS: readonly string[];

export class VeilBundleError extends Error {
  code: string;
  constructor(code: string, message?: string);
}

export function sha256Hex(value: string | Buffer): string;
export function deriveSessionKey(sessionKey?: string | Buffer | null): Buffer;

export interface VaultEntry {
  pseudonym: string;
  layer: string;
  hmacTag: string;
  occurrences: number;
}

export class PseudonymVault {
  constructor(sessionKey?: string | Buffer | null);
  key: Buffer;
  sessionTag: string;
  occurrences: number;
  byLayer: Record<string, number>;
  tokenFor(layer: string, canonicalValue: string, options?: { prefix?: string; rawValue?: string; extraRawValues?: string[] }): string;
  snapshot(): VaultEntry[];
  assertNoRawLeak(output: string): boolean;
}

export function sanitizeText(text: string, vault?: PseudonymVault): string;

export type BundleFormat = "auto" | "har" | "sarif" | "env" | "json" | "yaml" | "stacktrace" | "text";

export interface SanitizeSupportBundleArgs {
  content: string;
  format?: BundleFormat;
  sessionKey?: string;
  includeVault?: boolean;
}

export interface SanitizeResult {
  schema: "veilbundle.sanitize.v1";
  package: string;
  version: string;
  format: string;
  requestedFormat: string;
  sessionTag: string;
  sanitizedContent: string;
  stats: {
    totalRedactions: number;
    uniquePseudonyms: number;
    byLayer: Record<string, number>;
  };
  rawLeakCheck: {
    leaked: false;
    checkedUniqueValues: number;
    policy: string;
  };
  vault: VaultEntry[];
  vaultTruncated: boolean;
  vaultScope: "ephemeral" | "session";
  createdAt: string;
  mobile_companion?: MobileCompanion;
}

export function sanitizeSupportBundle(args: SanitizeSupportBundleArgs): SanitizeResult;

export interface Finding {
  code: string;
  severity?: string;
  detail?: string;
  offset?: number;
}

export interface ImageMetadataReport {
  schema: "veilbundle.image_metadata.v1";
  package: string;
  version: string;
  bytes: number;
  sha256: string;
  format: "png" | "jpeg" | "unknown";
  supported: boolean;
  validStructure: boolean;
  clean: boolean;
  cleanState: string;
  metadataSegments: number;
  textKeywords?: string[];
  trailingBytes?: number;
  findings: Finding[];
  chunksScanned?: number;
  segmentsScanned?: number;
  iccProfilePresent?: boolean;
  mobile_companion?: MobileCompanion;
}

export function inspectImageMetadata(imageBase64: string): ImageMetadataReport;
export function verifyImageMetadataClean(args: {
  imageBase64: string;
}): ImageMetadataReport;

export interface PdfAuditReport {
  schema: "veilbundle.pdf_audit.v1";
  package: string;
  version: string;
  bytes: number;
  sha256: string;
  supported: boolean;
  parsed: boolean;
  pdfVersion: string | null;
  encrypted: boolean;
  objectsScanned: number;
  objectStreamsDecoded: number;
  pageCount: number;
  contentStreamsResolved: number;
  extractableTextChars: number;
  pageTextChars: number;
  xobjectTextChars: number;
  annotationTextChars: number;
  textShowOperators: number;
  textSample: string;
  blackFillRectangles: number;
  annotationsCount: number;
  annotationSubtypes: string[];
  optionalContentLayers: number;
  embeddedFileRefs: number;
  clean: boolean;
  cleanState: string;
  findings: Finding[];
  evidenceLimitChars: number;
  mobile_companion?: MobileCompanion;
}

export function inspectPdfTextLayer(pdfBase64: string): PdfAuditReport;
export function auditPdfTextLayerClean(args: {
  pdfBase64: string;
}): PdfAuditReport;
