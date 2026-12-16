#!/usr/bin/env node
// Documentation guard: relative links + stale references.
// Run via `make check-docs`.
import fs from 'node:fs';
import path from 'node:path';

const root = process.cwd();
const docsDir = path.join(root, 'docs');
const files = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full);
    else if (entry.name.endsWith('.md')) files.push(full);
  }
}

if (fs.existsSync(docsDir)) walk(docsDir);
for (const name of ['AGENTS.md', 'GLOSSARY.md']) {
  const full = path.join(root, name);
  if (fs.existsSync(full)) files.push(full);
}

const linkPattern = /\]\(([^)\s]+)\)/g;
const forbidden = [
  { re: /docs\/archive\//, why: 'docs/archive 已删除，不要引用归档路径' },
  { re: /AUDIT-GAPS\.md/, why: 'AUDIT-GAPS.md 已清理，结论在 TODO/ARCHITECTURE' },
  { re: /service-account-design\.md/, why: 'service-account-design.md 已清理，结论在 ARCHITECTURE/C1/E1' },
  { re: /REMOTE-DEV-ENV\.md/, why: '已移动到 docs/runbooks/remote-dev-env.md' },
  { re: /\]\((?:\.\.\/)?email-delivery-acceptance\.md\)/, why: '已移动到 docs/runbooks/email-delivery-acceptance.md' },
  { re: /§15\.\d+/, why: '§15 已改为单一交付状态表，不再有 §15.x 子节' },
  { re: /§17\.\d+/, why: '§17 已改为依赖选型附录，不再有 §17.x 子节' },
  { re: /§4\.(?:[4-9]|1[0-9])/, why: 'ARCHITECTURE 只有 §4.1～§4.3' },
  { re: /reviews\/2026-12-(?:0[1-9])/, why: '过期评审轮次已清理，只有当前轮' },
  { re: /reviews\/2026-12-10\//, why: '2026-12-10 评审轮次已合并并删除' },
];

let links = 0;
const problems = [];
const isReview = (file) => path.relative(root, file).replace(/\\/g, '/').startsWith('docs/reviews/');

for (const file of files) {
  const text = fs.readFileSync(file, 'utf8');
  let match;
  while ((match = linkPattern.exec(text))) {
    links++;
    const raw = match[1];
    if (/^(?:https?:|mailto:|#)/i.test(raw)) continue;
    const target = raw.split('#')[0];
    if (!target) continue;
    const resolved = target.startsWith('/')
      ? path.join(root, target)
      : path.resolve(path.dirname(file), target);
    if (!fs.existsSync(resolved)) {
      problems.push(`${path.relative(root, file)} -> ${raw}（链接目标不存在）`);
    }
  }

  if (isReview(file)) continue;
  const lines = text.split(/\r?\n/);
  for (const rule of forbidden) {
    lines.forEach((line, index) => {
      // Allow explicit prohibitions such as “不建 docs/archive/”.
      if (/不建|不新增|不保留|不要引用|已删/.test(line)) return;
      if (rule.re.test(line)) {
        problems.push(`${path.relative(root, file)}:${index + 1} ${rule.why}`);
      }
    });
  }
}

if (fs.existsSync(path.join(docsDir, 'archive'))) {
  problems.push('docs/archive/ 仍存在；历史文档应并入现行文档后删除');
}

if (problems.length) {
  console.error(`check-docs: ${problems.length} problem(s) in ${files.length} files / ${links} links`);
  for (const problem of problems) console.error(`  - ${problem}`);
  process.exit(1);
}

console.log(`check-docs: OK (${files.length} files, ${links} links)`);
