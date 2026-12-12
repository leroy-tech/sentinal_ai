import { TraceRecorder } from '../../core/tracing';
import { createSentinelToolRegistry } from './analyzerTools';

export function createAnalyzerEnabledRegistry() {
  const recorder = new TraceRecorder();
  const registry = createSentinelToolRegistry(recorder);
  return { registry, recorder };
}
