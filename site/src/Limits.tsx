import { REPO_URL } from "./links";

const LIMITS = [
  "Requests signed with the key itself, like AWS SigV4, can't use placeholders yet.",
  "Only HTTP and HTTPS go through Hyperion. SSH, database and other raw TCP connections are refused.",
  "An agent that ignores the proxy and CA settings Hyperion gives it goes around it.",
  "Clients that pin certificates won't accept Hyperion's local CA.",
  "It runs on Linux and macOS. There is no Windows build.",
];

export function Limits() {
  return (
    <section aria-labelledby="limits" className="wrap">
      <h2 id="limits">Known limits</h2>
      <p className="mt-4 text-[17px] text-muted">Hyperion is at v0.1. This is what it doesn't do yet.</p>
      <ul className="mt-10 max-w-[720px] border-t border-border text-[16px] text-muted">
        {LIMITS.map((limit) => (
          <li key={limit} className="border-b border-border py-3.5">
            {limit}
          </li>
        ))}
        <li className="border-b border-border py-3.5">
          Found something else? <a href={`${REPO_URL}/issues`} className="text-fg">Open an issue on GitHub</a>.
        </li>
      </ul>
    </section>
  );
}
