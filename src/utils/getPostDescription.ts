import type { CollectionEntry } from "astro:content";
import remarkGfm from "remark-gfm";
import remarkMdx from "remark-mdx";
import remarkParse from "remark-parse";
import { unified } from "unified";

const DESCRIPTION_LENGTH = 200;
const markdownParser = unified().use(remarkParse).use(remarkGfm).freeze();
const mdxParser = markdownParser().use(remarkMdx).freeze();
const segmenter = new Intl.Segmenter(undefined, { granularity: "grapheme" });

const blockNodes = new Set([
  "root",
  "blockquote",
  "list",
  "listItem",
  "table",
  "tableRow",
  "mdxJsxFlowElement",
]);

type MarkdownNode = {
  type: string;
  value?: string;
  children?: MarkdownNode[];
};

function getPlainText(node: MarkdownNode): string {
  switch (node.type) {
    case "text":
    case "inlineCode":
      return node.value ?? "";
    case "break":
      return " ";
    case "footnoteDefinition":
      return "";
    default:
      return (
        node.children
          ?.map(getPlainText)
          .join(blockNodes.has(node.type) ? " " : "") ?? ""
      );
  }
}

export function getPostDescription(
  post: Pick<CollectionEntry<"posts">, "body" | "data" | "filePath">
): string {
  const { description } = post.data;
  if (description?.trim()) return description;
  if (!post.body) return "";

  const parser = post.filePath?.endsWith(".mdx") ? mdxParser : markdownParser;
  const text = getPlainText(parser.parse(post.body))
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^description(?:\s*[:：]\s*|\s+|$)/i, "");

  let length = 0;
  for (const { index } of segmenter.segment(text)) {
    if (length === DESCRIPTION_LENGTH) {
      return text.slice(0, index).trimEnd() + "......";
    }
    length++;
  }

  return text;
}
