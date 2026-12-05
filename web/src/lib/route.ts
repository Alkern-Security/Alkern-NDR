/** The current hash: page, the path after it ("id/997222", "185.220.101.4") and the "?" filters. key changes on every hash change. */
export type Route = { page: string; arg: string; query: URLSearchParams; key: number };
export type PageProps = { route: Route };
