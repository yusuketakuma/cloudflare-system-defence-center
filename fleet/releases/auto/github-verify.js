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
  const apiGet = async path => {
    let res;
    try {
      res = await fetcher(`https://api.github.com/repos/${repository}${path}`, {
        method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(10000),
        headers: {
          authorization: `Bearer ${token}`, accept: 'application/vnd.github+json',
          'x-github-api-version': '2022-11-28', 'user-agent': 'csdc-mcs-autoupdate-v3',
        },
      });
    } catch { throw new HttpError(503, 'GITHUB_VERIFY_UNAVAILABLE'); }
    // 404は対象resourceの消失を意味する確定的証拠(AT019再照合のauto-suspend判定に使う)。
    // それ以外の非200・redirect・壊れた応答は一時障害として503へ畳む。
    if (!res || res.status !== 200)
      throw new HttpError(res && res.status === 404 ? 404 : 503,
        res && res.status === 404 ? 'GITHUB_NOT_FOUND' : 'GITHUB_VERIFY_UNAVAILABLE');
    check(res.headers.get('content-type')?.includes('json') ?? false, 503, 'GITHUB_VERIFY_UNAVAILABLE');
    const text = await res.text();
    check(text.length <= MAX_BODY, 503, 'GITHUB_VERIFY_UNAVAILABLE');
    try { return strictJSON(text, 32); } catch { throw new HttpError(503, 'GITHUB_VERIFY_UNAVAILABLE'); }
  };
  return async ({ pub, verification }) => {
    const release = await apiGet(`/releases/${verification.github_release_id}`);
    // Release同一性: id/tag/draft/immutable/prerelease状態を照合。target_commitishはtag解決済みcommitと
    // 一致しない場合があるため照合しない(tag→commitは下のgit ref peelで別途照合)。
    // immutableは契約必須属性(不在・falseはfail-closed拒否)、prerelease=trueは配布対象外(AT002)。
    check(release && release.id === verification.github_release_id
      && release.tag_name === pub.tag && release.draft === false
      && release.immutable === true && release.prerelease !== true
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
    // tag→commit peelの中央側独立再検証(spec 4.5/4.6): 生ref OIDがpub.tag_oidと
    // 一致し、annotated tagは最大8段までobject連鎖を辿って最終commitが
    // pub.source_commitと一致することを確認する。lightweight tagはref=commit。
    // 循環・非commit終端・8段超過・ref名不一致はfail-closedで拒否する。
    const ref = await apiGet(`/git/ref/tags/${encodeURIComponent(pub.tag)}`);
    const refObj = ref && typeof ref.ref === 'string' ? ref.object : null;
    check(ref && ref.ref === `refs/tags/${pub.tag}` && refObj
      && refObj.sha === pub.tag_oid
      && (refObj.type === 'commit' || refObj.type === 'tag'), 422, 'GITHUB_TAG_MISMATCH');
    let peeled = null;
    if (refObj.type === 'commit') {
      peeled = refObj.sha;
    } else {
      const seen = new Set([refObj.sha]);
      let oid = refObj.sha;
      for (let depth = 0; depth < 8 && peeled === null; depth++) {
        const tagObj = await apiGet(`/git/tags/${oid}`);
        const inner = tagObj && tagObj.object;
        check(inner && (inner.type === 'commit' || inner.type === 'tag')
          && typeof inner.sha === 'string' && /^[0-9a-f]{40}$/.test(inner.sha), 422, 'GITHUB_TAG_MISMATCH');
        if (inner.type === 'commit') { peeled = inner.sha; break; }
        check(!seen.has(inner.sha), 422, 'GITHUB_TAG_MISMATCH');
        seen.add(inner.sha); oid = inner.sha;
      }
    }
    check(peeled === pub.source_commit, 422, 'GITHUB_TAG_MISMATCH');
    return { observed_at: now(),
      facts: { github_release_id: release.id, tag_name: release.tag_name,
        target_commitish: release.target_commitish, immutable: release.immutable, tag_oid: pub.tag_oid,
        peeled_commit: peeled, assets: facts } };
  };
}


/** acceptance collector用: lane job_refをGitHub Actions APIの実実行記録と照合する。 */
export function createGithubAcceptanceVerifier({ token, repository }, { fetcher = fetch } = {}) {
  const apiGet = async path => {
    let res;
    try {
      res = await fetcher(`https://api.github.com/repos/${repository}${path}`, {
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
    try { return strictJSON(text, 32); } catch { throw new HttpError(503, 'GITHUB_VERIFY_UNAVAILABLE'); }
  };
  return async acceptance => {
    const refs = acceptance.lanes.map(lane => lane.job_ref);
    check(refs.every(ref => ref !== null), 422, 'ACCEPTANCE_JOB_MISMATCH');
    const runId = refs[0].run_id, attempt = refs[0].run_attempt, workflowId = refs[0].workflow_id;
    check(refs.every(ref => ref.run_id === runId && ref.run_attempt === attempt && ref.workflow_id === workflowId),
      422, 'ACCEPTANCE_JOB_MISMATCH');
    const run = await apiGet(`/actions/runs/${runId}/attempts/${attempt}`);
    // run全体が対象commitで成功し、job_refのworkflow/attemptと一致することを確認する。
    // lane名の意味内容は固定されたCI定義側の責務で、中央は成功した実行事実だけを検証する。
    check(run && run.id === runId && run.status === 'completed' && run.conclusion === 'success'
      && run.event === 'push' && run.head_sha === acceptance.source.commit
      && run.workflow_id === workflowId && run.run_attempt === attempt,
      422, 'ACCEPTANCE_RUN_MISMATCH');
    const jobsDoc = await apiGet(`/actions/runs/${runId}/attempts/${attempt}/jobs?per_page=100`);
    const jobs = jobsDoc && Array.isArray(jobsDoc.jobs) ? jobsDoc.jobs : null;
    check(jobs !== null && jobsDoc.total_count === jobs.length && jobs.length <= 100, 422, 'ACCEPTANCE_JOB_MISMATCH');
    const byId = new Map(jobs.map(job => [job && job.id, job]));
    check(byId.size === jobs.length, 422, 'ACCEPTANCE_JOB_MISMATCH');
    for (const lane of acceptance.lanes) {
      const ref = lane.job_ref, job = byId.get(ref.job_id);
      check(job && job.id === ref.job_id && job.name === lane.lane && job.run_id === ref.run_id
        && job.run_attempt === ref.run_attempt && job.head_sha === acceptance.source.commit
        && job.status === 'completed' && job.conclusion === 'success',
        422, 'ACCEPTANCE_JOB_MISMATCH');
    }
    return { run_id: runId, run_attempt: attempt, workflow_id: workflowId };
  };
}
