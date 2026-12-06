import { REPO_URL } from "./links";

const LIMITS = [
  "Custom request-signing schemes other than AWS SigV4 can't use placeholders. SigV4 goes through the --aws broker.",
  "Raw TCP and UDP aren't inspected. HTTP, HTTPS, WebSocket, Postgres, Redis and ssh-agent are; other CONNECT tunnels are closed.",
  "In default mode, an agent running as your user can read your files or ignore the proxy settings. --strict closes that on Linux and macOS.",
  "Clients that pin certificates won't accept Hyperion's local CA. Splice those hosts instead.",
  "--strict fails closed on Windows. Use WSL 2, hyp docker run, or a Linux VM behind hyp gateway.",
];

export function Limits() {
  return (
    <section aria-labelledby="limits" className="wrap">
      <h2 id="limits">Known limits</h2>
      <p className="mt-4 text-[17px] text-muted">Hyperion is at v0.3. This is what it doesn't do yet.</p>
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
