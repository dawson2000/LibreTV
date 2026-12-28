import { handleApi } from '../../../server-api/api.mjs';

const MAX_BYTES = 12 * 1024 * 1024;

async function fetchText(url, { timeout, accept, referer }) {
  const response = await fetch(url, {
    signal: AbortSignal.timeout(timeout),
    headers: {
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
      Accept: accept,
      Referer: referer || `${new URL(url).origin}/`
    }
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  if (Number(response.headers.get('content-length')) > MAX_BYTES) throw new Error('内容过大');
  return { body: await response.text(), url: response.url };
}

export const onRequest = ({ request, env }) => handleApi(request, { apiKey: env.API_KEY, fetchText });
