# Releasing `@dhuri/one`

Releases go out from CI, from a tag named `typescript-v<version>` that matches `package.json`.

## Once

1. Create the `dhuri` organization on npm.
2. Publish `0.1.0` by hand (`npm publish` from this directory), because npm only lets a trusted publisher be added to a package that exists.
3. On npmjs.com, add a trusted publisher to the package: this repository, workflow `sdk-typescript.yml`, environment `npm`.
4. In the repository settings, create the `npm` environment with required reviewers, so every release is approved.

## Each release

1. Set the version in `package.json` and merge.
2. Tag and push: `git tag typescript-v0.2.0 && git push origin typescript-v0.2.0`.
3. Approve the run.
