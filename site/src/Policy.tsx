import { generate, parse } from "sugar-high/core";
import * as toml from "sugar-high/lang/toml";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

const PRESETS = [
  ["stripe", "charges, refunds, payouts"],
  ["github", "deletes, releases, merges"],
  ["cloud", "Vercel, Fly and Cloudflare writes"],
  ["messaging", "Slack, Resend and SendGrid sends"],
] as const;

const EXAMPLE = `[[rules]]
id      = "freeze-stripe-writes"
action  = "freeze"
hosts   = ["api.stripe.com"]
methods = ["POST", "DELETE"]
paths   = ["/v1/refunds*"]

[[rules]]
id      = "deny-prod-deletes"
action  = "deny"
hosts   = ["*.prod.internal"]
methods = ["DELETE"]`;

const LINES = generate(parse(EXAMPLE, toml));

export function Policy() {
  return (
    <section aria-labelledby="policy">
      <h2 id="policy">Policy</h2>
      <p>
        Start from a preset, or write rules in <code>hyperion.toml</code>. The first matching rule wins.
      </p>
      <div className="mt-4">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="font-mono font-normal">--preset</TableHead>
              <TableHead>What it holds</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {PRESETS.map(([name, holds]) => (
              <TableRow key={name}>
                <TableCell className="font-mono text-[13px]">{name}</TableCell>
                <TableCell className="text-muted">{holds}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <pre className="sh bg-code mt-6 overflow-x-auto rounded-lg p-4 leading-[1.7]">
        <code>
          {LINES.map((line, i) => (
            <span key={i} className={line.properties.className}>
              {line.children.map((token, j) => (
                <span key={j} className={token.properties.className} style={token.properties.style}>
                  {token.children.map((text) => text.value).join("")}
                </span>
              ))}
              {"\n"}
            </span>
          ))}
        </code>
      </pre>
    </section>
  );
}
