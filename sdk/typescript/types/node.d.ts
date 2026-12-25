// The little of Node.js this package uses, so that it compiles with nothing installed. Not published.
declare module "node:fs" {
  export function readFileSync(path: string, encoding: "utf8"): string;
}

declare const process: { readonly env: Record<string, string | undefined> };
