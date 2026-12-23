import { describe, expect, it } from "vitest";
import type { Schema } from "../../api/client";
import {
  layerCurrentSource,
  selectLayerSnapshot,
} from "../../api/queries/layers";

const commit = "a".repeat(40);

function snapshot(
  id: number,
  commit_sha: string,
  subdir: string | null,
): Schema["Snapshot"] {
  return {
    id,
    commit_sha,
    subdir,
    manifest_sha256: "b".repeat(64),
    commit_time: null,
    commit_author: null,
    commit_subject: null,
    created_at: 1,
  };
}

describe("layer snapshot selection", () => {
  const newest = snapshot(9, commit, "other");
  const wanted = snapshot(5, commit, "layers/core+extras");
  const page = {
    items: [newest, snapshot(8, "b".repeat(40), wanted.subdir)],
    next_before: 8,
  };
  const older = { items: [wanted], next_before: null };
  const source = layerCurrentSource({
    url: "git@git.example.org:company/layer.git?subdir=layers%2Fcore%2Bextras#main",
    current_commit: commit,
    state: "idle",
    checked_at: null,
    synced_at: null,
    last_error: null,
    sync_required_after_unlock: false,
  });

  it("matches both the commit and decoded subdirectory in loaded pages", () => {
    expect(selectLayerSnapshot([page, older], source)).toEqual({
      snapshot: wanted,
      current: true,
    });
  });

  it("falls back to the newest available snapshot without calling it current", () => {
    expect(selectLayerSnapshot([page], source)).toEqual({
      snapshot: newest,
      current: false,
    });
    expect(selectLayerSnapshot([page, older], null)).toEqual({
      snapshot: newest,
      current: false,
    });
  });

  it("distinguishes the Git root from a named subdirectory", () => {
    const root = snapshot(3, commit, null);
    expect(
      selectLayerSnapshot([page, { items: [root], next_before: null }], {
        commit,
        subdir: null,
      }),
    ).toEqual({ snapshot: root, current: true });
  });

  it("does not invent a snapshot for an empty project", () => {
    expect(
      selectLayerSnapshot([{ items: [], next_before: null }], source),
    ).toEqual({
      snapshot: undefined,
      current: false,
    });
  });
});
