/**
 * Multimodal System-1 consensus (`decide_multimodal`) over text, documents, and images.
 */

import { readFileSync } from "node:fs";
import { extname } from "node:path";
import { SYSTEM_ONE_MODELS, buildMultimodalState, mergeSystemOneConsensus } from "./systemone.js";
import { resolveSafeLocalFile } from "./workspace-guard.js";

function encodeImageInput(img) {
  if (!img || typeof img !== "string") return null;
  if (img.startsWith("data:")) return img;
  if (img.startsWith("http://") || img.startsWith("https://")) {
    throw new Error("Remote image URLs are disabled; pass a data URI or a workspace-local image file path.");
  }
  const safePath = resolveSafeLocalFile(img);
  const ext = extname(safePath).toLowerCase();
  const mime = ext === ".jpg" || ext === ".jpeg" ? "image/jpeg" : ext === ".webp" ? "image/webp" : "image/png";
  return `data:${mime};base64,${readFileSync(safePath).toString("base64")}`;
}

function formatDocumentInputs(documents = []) {
  const blocks = [];
  for (const doc of documents) {
    if (!doc) continue;
    if (typeof doc === "string") {
      blocks.push(doc);
    } else if (typeof doc === "object") {
      const title = doc.title || doc.path || "Document";
      let content = doc.content ?? "";
      if (!content && doc.path) {
        const safePath = resolveSafeLocalFile(doc.path);
        content = readFileSync(safePath, "utf8").slice(0, 32000);
      }
      if (content) blocks.push(`--- ${title} ---\n${content}`);
    }
  }
  return blocks;
}

export async function toolDecideMultimodal(args, omlxRequest) {
  const questions = args.questions;
  if (!questions || typeof questions !== "object" || Object.keys(questions).length === 0) {
    throw new Error("questions object (noul/choice/score) is required.");
  }
  const images = (Array.isArray(args.images) ? args.images : []).map(encodeImageInput).filter(Boolean);
  const docBlocks = formatDocumentInputs(Array.isArray(args.documents) ? args.documents : []);
  const state = buildMultimodalState(args.text, docBlocks);

  const hasVision = images.length > 0;
  const pool = hasVision ? SYSTEM_ONE_MODELS.multimodal : SYSTEM_ONE_MODELS.text;
  const models = args.ensemble ? pool.slice(0, 2) : [String(args.model || pool[0])];

  const t0 = performance.now();
  const perModel = await Promise.all(
    models.map(async (model) => {
      const mt0 = performance.now();
      const body = { model, state, questions };
      if (hasVision) body.images = images;
      try {
        const res = await omlxRequest("POST", "/v1/systemone", body, 60000);
        return { model, ok: true, duration_ms: Math.round(performance.now() - mt0), answers: res.answers, usage: res.usage };
      } catch (err) {
        return { model, ok: false, duration_ms: Math.round(performance.now() - mt0), error: String(err?.message || err) };
      }
    })
  );

  return {
    ok: perModel.some((r) => r.ok),
    multimodal: { text: Boolean(args.text), documents: docBlocks.length, images: images.length },
    models_used: models,
    ensemble: Boolean(args.ensemble),
    duration_ms: Math.round(performance.now() - t0),
    answers: mergeSystemOneConsensus(perModel),
    per_model: perModel,
  };
}
