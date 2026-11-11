import { HttpError, strictJSON } from '../../../src/security.js';

// C4 register: callerのGithubVerificationを信用せず、中央がGitHub APIから
// Release ID/tag/asset集合を再照合する。tokenはenv secret、通信は
// no-redirect・timeout・応答サイズ上限付き。検証結果はregister側で
// github_release_proof_sha256へ束縛する。
const check = (ok, status = 400, code = 'CONTRACT_INVALID') => { if (!ok) throw new HttpError(status, code); };
const MAX_BODY = 1024 * 1024;

/** env設定からverifierを構成する。token/repository未設定ならnull(fail-closedは呼出側)。 */
export function githubVerifierConfig(env) {
  const token = typeof env.MCS_GITHUB_API_TOKEN === 'string' && env.MCS_GITHUB_API_TOKEN.length >= 8
    ? env.MCS_GITHUB_API_TOKEN : null;
  const repository = typeof env.MCS_GITHUB_REPOSITORY === 'string'
    && /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(env.MCS_GITHUB_REPOSITORY) ? env.MCS_GITHUB_REPOSITORY : null;
  return token && repository ? { token, repository } : null;
}

/**
 * verifyRelease seamの実装。({pub, verification})を受け、GitHub APIの
 * release+asset digestを再照合してproof材料を返す。
 */
export function createGithubVerifier({ token, repository }, { fetcher = fetch, now = Date.now } = {}) {
  return async ({ pub, verification }) => {
    const url = `https://api.github.com/repos/${repository}/releases/${verification.github_release_id}`;
    let res;
    try {
      res = await fetcher(url, {
        method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(10000),
        headers: {
          authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28', 'user-agent': 'csdc-mcs-autoupdate-v3',
        },
      });
    } catch { throw new HttpError(503, 'GITHUB_VERIFY_UNAVAILABLE'); }
    check(res && res.status === 200, 503, 'GITHUB_VERIFY_UNAVAILABLE');
    check(res.headers.get('content-type')?.includes('json') ?? false, 503, 'GITHUB_VERIFY_UNAVAILABLE');
    const text = await res.text();
    check(text.length <= MAX_BODY, 503, 'GITHUB_VERIFY_UNAVAILABLE');
    let release;
    try { release = strictJSON(text, 32); } catch { throw new HttpError(503, 'GITHUB_VERIFY_UNAVAILABLE'); }
    // Release同一性: id/tag/draft状態を照合。target_commitishはtag解決済みcommitと
    // 一致しない場合があるため照合しない(tag→commitはgit object側の責務)。
    check(release && release.id === verification.github_release_id
      && release.tag_name === pub.tag && release.draft === false
      && typeof release.target_commitish === 'string', 422, 'GITHUB_RELEASE_MISMATCH');
    const observed = Array.isArray(release.assets) ? release.assets : null;
    check(observed !== null && observed.length <= 64, 422, 'GITHUB_RELEASE_MISMATCH');
    // caller申告asset集合をAPI観測で再照合: name/size/digest完全一致・過不足なし。
    const claimed = verification.assets;
    check(observed.length === claimed.length, 422, 'GITHUB_ASSET_MISMATCH');
    const byName = new Map();
    for (const a of observed) {
      check(a && typeof a.name === 'string' && Number.isSafeInteger(a.id) && Number.isSafeInteger(a.size)
        && typeof a.digest === 'string' && /^sha256:[0-9a-f]{64}$/.test(a.digest), 422, 'GITHUB_ASSET_MISMATCH');
      check(!byName.has(a.name), 422, 'GITHUB_ASSET_MISMATCH');
      byName.set(a.name, a);
    }
    const facts = [];
    for (const c of claimed) {
      const a = byName.get(c.name);
      check(a && a.size === c.size && a.digest === 'sha256:' + c.sha256, 422, 'GITHUB_ASSET_MISMATCH');
      facts.push({ asset_id: a.id, name: a.name, size: a.size, sha256: c.sha256 });
    }
    facts.sort((x, y) => x.name < y.name ? -1 : x.name > y.name ? 1 : 0);
    return { observed_at: now(),
      facts: { github_release_id: release.id, tag_name: release.tag_name,
        target_commitish: release.target_commitish, assets: facts } };
  };
}

