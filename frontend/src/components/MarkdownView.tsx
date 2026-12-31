import React, { useState } from 'react';
import { Check, Copy } from 'lucide-react';

interface MarkdownViewProps {
  content: string;
}

function renderInline(text: string): React.ReactNode[] {
  const tokens: React.ReactNode[] = [];
  const regex = /(`[^`]+`|\*\*[^*]+\*\*)/g;
  let lastIdx = 0;
  let match: RegExpExecArray | null;
  let key = 0;

  while ((match = regex.exec(text)) !== null) {
    if (match.index > lastIdx) {
      tokens.push(text.slice(lastIdx, match.index));
    }
    const token = match[0];
    if (token.startsWith('`') && token.endsWith('`')) {
      tokens.push(
        <code
          key={`c-${key++}`}
          className="mono"
          style={{
            background: '#1e293b',
            padding: '1px 5px',
            borderRadius: '4px',
            color: '#67e8f9',
            fontSize: '0.82em',
          }}
        >
          {token.slice(1, -1)}
        </code>,
      );
    } else if (token.startsWith('**') && token.endsWith('**')) {
      tokens.push(
        <strong key={`b-${key++}`} style={{ color: '#f8fafc', fontWeight: 700 }}>
          {token.slice(2, -2)}
        </strong>,
      );
    }
    lastIdx = regex.lastIndex;
  }
  if (lastIdx < text.length) {
    tokens.push(text.slice(lastIdx));
  }
  return tokens;
}

export const CodeBlock: React.FC<{ lang?: string; code: string }> = ({ lang = 'text', code }) => {
  const [copied, setCopied] = useState(false);

  const handleCopy = () => {
    navigator.clipboard.writeText(code).catch(() => {});
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="code-block-wrap">
      <div className="code-block-bar">
        <span>{lang || 'snippet'}</span>
        <button className="btn btn-sm" onClick={handleCopy} type="button">
          {copied ? <Check size={12} color="#34d399" /> : <Copy size={12} />}
          {copied ? 'Copied' : 'Copy'}
        </button>
      </div>
      <pre className="code-block-pre">{code}</pre>
    </div>
  );
};

export const MarkdownView: React.FC<MarkdownViewProps> = ({ content }) => {
  if (!content || !content.trim()) {
    return <p style={{ color: 'var(--text-muted)', fontSize: '0.85rem' }}>No content generated.</p>;
  }

  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const blocks: React.ReactNode[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];

    // Fenced code block
    if (line.trim().startsWith('```')) {
      const lang = line.trim().slice(3).trim() || 'text';
      const codeLines: string[] = [];
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        codeLines.push(lines[i]);
        i++;
      }
      blocks.push(<CodeBlock key={`cb-${i}`} lang={lang} code={codeLines.join('\n')} />);
      i++;
      continue;
    }

    // Horizontal rule
    if (/^---+$/.test(line.trim())) {
      blocks.push(<hr key={`hr-${i}`} style={{ border: 'none', borderTop: '1px solid var(--border-subtle)', margin: '12px 0' }} />);
      i++;
      continue;
    }

    // Headings
    const hMatch = /^(#{1,4})\s+(.+)$/.exec(line);
    if (hMatch) {
      const level = hMatch[1].length;
      const styles: Record<number, React.CSSProperties> = {
        1: { fontSize: '1.2rem', color: '#ffffff', margin: '14px 0 8px 0', borderBottom: '1px solid var(--border-subtle)', paddingBottom: '5px' },
        2: { fontSize: '1.05rem', color: '#6ee7b7', margin: '13px 0 6px 0' },
        3: { fontSize: '0.95rem', color: '#38bdf8', margin: '11px 0 5px 0' },
        4: { fontSize: '0.88rem', color: '#e2e8f0', margin: '9px 0 4px 0' },
      };
      blocks.push(
        <div key={`h-${i}`} style={{ fontWeight: 700, ...styles[level] }}>
          {renderInline(hMatch[2])}
        </div>,
      );
      i++;
      continue;
    }

    // Unordered list
    if (/^\s*[-*]\s+/.test(line)) {
      const items: React.ReactNode[] = [];
      while (i < lines.length && /^\s*[-*]\s+/.test(lines[i])) {
        const text = lines[i].replace(/^\s*[-*]\s+/, '');
        items.push(
          <li key={`li-${i}`} style={{ marginBottom: '4px', lineHeight: 1.55 }}>
            {renderInline(text)}
          </li>,
        );
        i++;
      }
      blocks.push(
        <ul key={`ul-${i}`} style={{ margin: '6px 0 10px 0', paddingLeft: '20px', color: '#cbd5e1', fontSize: '0.87rem' }}>
          {items}
        </ul>,
      );
      continue;
    }

    // Ordered list
    if (/^\s*\d+\.\s+/.test(line)) {
      const items: React.ReactNode[] = [];
      while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
        const text = lines[i].replace(/^\s*\d+\.\s+/, '');
        items.push(
          <li key={`oli-${i}`} style={{ marginBottom: '4px', lineHeight: 1.55 }}>
            {renderInline(text)}
          </li>,
        );
        i++;
      }
      blocks.push(
        <ol key={`ol-${i}`} style={{ margin: '6px 0 10px 0', paddingLeft: '20px', color: '#cbd5e1', fontSize: '0.87rem' }}>
          {items}
        </ol>,
      );
      continue;
    }

    // Empty line
    if (!line.trim()) {
      i++;
      continue;
    }

    // Normal paragraph
    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() &&
      !lines[i].trim().startsWith('```') &&
      !/^#{1,4}\s+/.test(lines[i]) &&
      !/^\s*[-*]\s+/.test(lines[i]) &&
      !/^\s*\d+\.\s+/.test(lines[i]) &&
      !/^---+$/.test(lines[i].trim())
    ) {
      paraLines.push(lines[i]);
      i++;
    }
    blocks.push(
      <p key={`p-${i}`} style={{ margin: '6px 0', lineHeight: 1.58, color: '#cbd5e1', fontSize: '0.88rem' }}>
        {renderInline(paraLines.join(' '))}
      </p>,
    );
  }

  return <div>{blocks}</div>;
};
