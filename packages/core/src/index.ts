export { ENGINE_TYPES, type EngineType } from "./domain/EngineType.js";
export { Finding, type FindingLocation, type FindingProps } from "./domain/Finding.js";
export { SEVERITIES, severityRank, type Severity } from "./domain/Severity.js";
export { type EngineScanResult, ScanEngine, type ScanOptions } from "./engines/ScanEngine.js";
export {
  AegisCodeError,
  DependencyError,
  InvalidInputError,
  ScanFailedError,
  TargetUnreachableError,
} from "./errors.js";
export { type DynamicScanOptions, ScanPipeline, type ScanResult } from "./pipeline/ScanPipeline.js";
export { TargetPolicy } from "./pipeline/TargetPolicy.js";
export { ProcessRunner, type ProcessResult, type RunOptions } from "./process/ProcessRunner.js";
export { FindingsStore, type FindingsFilter } from "./store/FindingsStore.js";
