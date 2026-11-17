import rawConfig from '../config.json';
import { Env, NormalizedAppConfig } from './types';
import { handleRequest, normalizeConfig } from './router';

export { timingSafeEqual, normalizeConfig, handleRequest } from './router';

const bundledConfig = normalizeConfig(rawConfig);
let cachedEnvConfigRaw: string | undefined;
let cachedEnvConfig: NormalizedAppConfig | undefined;

function resolveConfig(env: Env): NormalizedAppConfig {
  if (env?.CONFIG) {
    if (env.CONFIG !== cachedEnvConfigRaw) {
      cachedEnvConfig = normalizeConfig(JSON.parse(env.CONFIG));
      cachedEnvConfigRaw = env.CONFIG;
    }
    return cachedEnvConfig!;
  }
  return bundledConfig;
}

export default {
  async fetch(request: Request, env: Env, _ctx: ExecutionContext): Promise<Response> {
    try {
      const appConfig = resolveConfig(env);
      return await handleRequest(request, appConfig);
    } catch (err: any) {
      console.error('[aptor] config resolution error:', err);
      return new Response('Configuration Error\n', {
        status: 500,
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
      });
    }
  },
};
