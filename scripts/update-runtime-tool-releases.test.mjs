import assert from 'node:assert/strict';
import { test } from 'node:test';
import { latestGitHubReleaseCommit } from './update-runtime-tool-releases.mjs';

const repo = 'NVIDIA/skillspector';
const api = 'https://api.github.com/repos/NVIDIA/skillspector';
const taggedCommit = '507556b02a3025923859f9e6bc3b539d46ef8c4e';
const stable = { draft: false, prerelease: false, tag_name: 'v2.14.0' };

test('resolves the stable release tag to an immutable commit', async (t) => {
  const fetch = t.mock.method(globalThis, 'fetch', async (url) => {
    if (url === `${api}/releases/latest`) {
      return Response.json(stable);
    }
    assert.equal(url, `${api}/commits/v2.14.0`);
    return Response.json({ sha: taggedCommit });
  });

  assert.equal(await latestGitHubReleaseCommit(repo), taggedCommit);
  assert.equal(fetch.mock.callCount(), 2);
});

test('rejects a draft, prerelease, or development ref before looking up a commit', async (t) => {
  for (const release of [
    { ...stable, draft: true },
    { ...stable, prerelease: true },
    { ...stable, tag_name: 'v2.14.0-rc.1' },
    { ...stable, tag_name: 'HEAD' },
  ]) {
    const fetch = t.mock.method(globalThis, 'fetch', async () => Response.json(release));
    await assert.rejects(latestGitHubReleaseCommit(repo), /did not return a stable release tag/);
    assert.equal(fetch.mock.callCount(), 1);
    fetch.mock.restore();
  }
});

test('rejects an unavailable tag or a non-exact commit', async (t) => {
  for (const response of [
    new Response(null, { status: 404 }),
    Response.json({ sha: taggedCommit.slice(0, 7) }),
  ]) {
    const fetch = t.mock.method(globalThis, 'fetch', async (url) =>
      url.endsWith('/releases/latest') ? Response.json(stable) : response,
    );
    await assert.rejects(latestGitHubReleaseCommit(repo), /release tag (lookup failed|did not resolve)/);
    assert.equal(fetch.mock.callCount(), 2);
    fetch.mock.restore();
  }
});
