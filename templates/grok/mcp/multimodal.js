/**
 * Multimodal System-1 consensus (`decide_multimodal`) over text, documents, and images.
 */

import { closeSync, openSync, readFileSync, readSync, statSync } from "node:fs";
import { extname } from "node:path";
import {
  SYSTEM_ONE_MODELS,
  buildMultimodalState,
  isValidSystemOneAnswers,
  mergeSystemOneConsensus,
} from "./systemone.js";
import { resolveSafeLocalFile } from "./workspace-guard.js";

const MAX_IMAGE_BYTES = 5 * 1024 * 1024;
const MAX_DOC_BYTES = 32 * 1024;
const MAX_TOTAL_DOC_BYTES = 64 * 1024;
const ALLOWED_IMAGE_MIMES = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
};

function encodeImageInput(img) {
  if (!img || typeof img !== "string") return null;
  if (img.startsWith("data:image/")) return img;
  if (img.startsWith("data:") || img.startsWith("http://") || img.startsWith("https://")) {
    throw new Error("Only data:image/* URIs or workspace-local image file paths (.png/.jpg/.webp) are allowed.");
  }
  const safePath = resolveSafeLocalFile(img);
  const ext = extname(safePath).toLowerCase();
  const mime = ALLOWED_IMAGE_MIMES[ext];
  if (!mime) {
    throw new Error(`Unsupported image extension '${ext}'. Allowed: .png, .jpg, .jpeg, .webp`);
  }
  const st = statSync(safePath);
  if (st.size > MAX_IMAGE_BYTES) {
    throw new Error(`Image '${img}' exceeds ${MAX_IMAGE_BYTES} byte limit (${st.size} bytes).`);
  }
  return `data:${mime};base64,${readFileSync(safePath).toString("base64")}`;
}

function formatDocumentInputs(documents = []) {
  const blocks = [];
  let remaining = MAX_TOTAL_DOC_BYTES;
  for (const doc of documents) {
    if (!doc || remaining <= 0) continue;
    if (typeof doc === "string") {
      const slice = doc.slice(0, Math.min(MAX_DOC_BYTES, remaining));
      if (slice) {
        blocks.push(slice);
        remaining -= slice.length;
      }
    } else if (typeof doc === "object") {
      const title = doc.title || doc.path || "Document";
      let content = typeof doc.content === "string" ? doc.content : "";
      const budget = Math.min(MAX_DOC_BYTES, remaining);
      if (!content && doc.path) {
        const safePath = resolveSafeLocalFile(doc.path);
        const fd = openSync(safePath, "r");
        try {
          const buf = Buffer.allocUnsafe(budget);
          const bytesRead = readSync(fd, buf, 0, budget, 0);
          content = buf.subarray(0, bytesRead).toString("utf8");
        } finally {
          closeSync(fd);
        }
      }
      const slice = content.slice(0, budget);
      if (slice) {
        blocks.push(`--- ${title} ---\n${slice}`);
        remaining -= slice.length;
      }
    }
  }
  return blocks;
}

export async function toolDecideMultimodal(args, omlxRequest) {
  const questions = args.questions;
  if (!questions || typeof questions !== "object" || Array.isArray(questions) || Object.keys(questions).length === 0) {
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
        if (!isValidSystemOneAnswers(res?.answers)) {
          return {
            model,
            ok: false,
            duration_ms: Math.round(performance.now() - mt0),
            error: "Upstream SystemOne response missing valid answers object",
          };
        }
        return { model, ok: true, duration_ms: Math.round(performance.now() - mt0), answers: res.answers, usage: res.usage };
      } catch (err) {
        return { model, ok: false, duration_ms: Math.round(performance.now() - mt0), error: String(err?.message || err) };
      }
    })
  );

  const answers = mergeSystemOneConsensus(perModel);
  const hasConsensus = Object.keys(answers).length > 0;
  return {
    ok: perModel.some((r) => r.ok) && hasConsensus,
    multimodal: { text: Boolean(args.text), documents: docBlocks.length, images: images.length },
    models_used: models,
    ensemble: Boolean(args.ensemble),
    duration_ms: Math.round(performance.now() - t0),
    answers,
    per_model: perModel,
  };
}
