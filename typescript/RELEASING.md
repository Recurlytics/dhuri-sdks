# Releasing `@dhuri/one`

Releases go out from CI, from a tag named `typescript-v<version>` that matches `package.json`.

## Once

1. Create the `dhuri` organization on npm.
2. Publish `0.1.0` by hand (`npm publish` from this directory), because npm only lets a trusted publisher be added to a package that exists.
3. In the package's settings on npmjs.com, add a trusted publisher: GitHub Actions, organization `Recurlytics`, repository `dhuri-sdks`, workflow `sdk-typescript.yml`, environment `npm`. Under allowed actions, leave `npm publish` unchecked, so CI can only stage a release.
4. Under publishing access, require two-factor authentication and disallow tokens.

## Each release

1. Set the version in `package.json` and merge.
2. Tag and push: `git tag typescript-v0.2.0 && git push origin typescript-v0.2.0`.
3. When the run finishes, approve the version under Staged Packages on npmjs.com.
