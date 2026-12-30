export async function latestGitHubReleaseCommit(repo) {
  const api = `https://api.github.com/repos/${repo}`;
  const releaseResponse = await fetch(`${api}/releases/latest`);
  if (!releaseResponse.ok) {
    throw new Error(`Latest GitHub release lookup failed for ${repo}: ${releaseResponse.status}`);
  }
  const release = await releaseResponse.json();
  if (
    release.draft !== false ||
    release.prerelease !== false ||
    typeof release.tag_name !== 'string' ||
    !/^v\d+\.\d+\.\d+$/.test(release.tag_name)
  ) {
    throw new Error(`GitHub did not return a stable release tag for ${repo}`);
  }
  const commitResponse = await fetch(`${api}/commits/${encodeURIComponent(release.tag_name)}`);
  if (!commitResponse.ok) {
    throw new Error(`GitHub release tag lookup failed for ${repo}@${release.tag_name}: ${commitResponse.status}`);
  }
  const commit = await commitResponse.json();
  if (typeof commit.sha !== 'string' || !/^[a-f0-9]{40}$/.test(commit.sha)) {
    throw new Error(`GitHub release tag did not resolve to an exact commit for ${repo}@${release.tag_name}`);
  }
  console.log(`${repo} stable release ${release.tag_name}: ${commit.sha}`);
  return commit.sha;
}
