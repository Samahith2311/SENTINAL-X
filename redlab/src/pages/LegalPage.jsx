// REDLAB Legal Terms & Privacy Page per SPEC §15, §17
import React, { useState, useEffect } from "react";
import { Link, useLocation } from "react-router-dom";
import ReactMarkdown from "react-markdown";
import { ArrowLeft, FileText } from "lucide-react";
import { redlabApi } from "../lib/api";

export function LegalPage({ docName: propDocName }) {
  const location = useLocation();
  const docName = propDocName || (location.pathname.includes("privacy") ? "privacy" : "terms");

  const [doc, setDoc] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  const fetchDoc = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await redlabApi.getLegal(docName);
      setDoc(data);
    } catch (err) {
      setError(err.message || "Failed to load document");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDoc();
  }, [docName]);

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <Link to="/" className="inline-flex items-center gap-2 text-xs text-muted hover:text-text transition-colors">
          <ArrowLeft className="w-4 h-4" /> Back to scenarios
        </Link>
      </div>

      <div className="bg-surface border border-border rounded-lg p-6 sm:p-8">
        {loading ? (
          <div className="space-y-3">
            <div className="h-6 w-48 bg-raised rounded" />
            <div className="h-4 w-96 max-w-full bg-raised rounded" />
            <div className="h-32 bg-raised rounded" />
          </div>
        ) : error ? (
          <div className="p-4 bg-raised border border-coral rounded-md text-xs text-coral">
            {error}
          </div>
        ) : (
          <article className="space-y-4">
            <div className="border-b border-border pb-4 mb-4">
              <div className="flex items-center gap-2 text-muted text-xs font-mono mb-2">
                <FileText className="w-4 h-4" />
                <span>Legal and acceptable use &bull; v{doc.version}</span>
              </div>
              <h1 className="text-xl font-medium text-text">
                {docName === "terms" ? "Acceptable use policy and lab agreement" : "Privacy notice"}
              </h1>
            </div>

            <div className="max-w-none text-xs text-text leading-relaxed font-sans space-y-3">
              <ReactMarkdown
                components={{
                  h1: ({ node, ...props }) => <h2 className="text-base font-medium text-text mt-4 mb-2 border-b border-border pb-1" {...props} />,
                  h2: ({ node, ...props }) => <h3 className="text-xs font-medium text-text mt-4 mb-1" {...props} />,
                  p: ({ node, ...props }) => <p className="mb-3 leading-relaxed text-muted" {...props} />,
                  ul: ({ node, ...props }) => <ul className="list-disc pl-5 mb-3 space-y-1 text-muted" {...props} />,
                  code: ({ node, ...props }) => <code className="bg-raised font-mono px-1 rounded text-text text-xs" {...props} />,
                  blockquote: ({ node, ...props }) => (
                    <blockquote className="border-l-2 border-border pl-4 text-muted my-2 py-1" {...props} />
                  ),
                }}
              >
                {doc.markdown}
              </ReactMarkdown>
            </div>
          </article>
        )}
      </div>
    </div>
  );
}
