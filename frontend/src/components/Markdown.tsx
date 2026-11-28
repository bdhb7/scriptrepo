import ReactMarkdown, { type Components } from "react-markdown";

// react-markdown never renders raw HTML (no rehype-raw) and its default urlTransform
// drops javascript:/data: URLs, so descriptions cannot inject markup or script.
const components: Components = {
  a: ({ node: _node, ...props }) => (
    <a {...props} target="_blank" rel="noopener noreferrer nofollow" className="text-indigo-600 underline" />
  ),
  img: () => null, // no remote images: they would leak viewers' IPs to third parties
  h1: ({ node: _node, ...p }) => <h3 className="mt-3 text-lg font-semibold" {...p} />,
  h2: ({ node: _node, ...p }) => <h4 className="mt-3 font-semibold" {...p} />,
  h3: ({ node: _node, ...p }) => <h5 className="mt-2 font-semibold" {...p} />,
  ul: ({ node: _node, ...p }) => <ul className="ml-5 list-disc" {...p} />,
  ol: ({ node: _node, ...p }) => <ol className="ml-5 list-decimal" {...p} />,
  code: ({ node: _node, ...p }) => (
    <code className="rounded bg-zinc-100 px-1 font-mono text-[0.9em] dark:bg-zinc-800" {...p} />
  ),
  pre: ({ node: _node, ...p }) => (
    <pre className="overflow-x-auto rounded bg-zinc-100 p-2 dark:bg-zinc-800" {...p} />
  ),
  blockquote: ({ node: _node, ...p }) => (
    <blockquote className="border-l-4 border-zinc-300 pl-3 text-zinc-600 dark:border-zinc-700 dark:text-zinc-400" {...p} />
  ),
};

export function Markdown({ children }: { children: string }) {
  return (
    <div className="space-y-2 text-sm leading-relaxed">
      <ReactMarkdown components={components}>{children}</ReactMarkdown>
    </div>
  );
}
