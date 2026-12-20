import { useLocation } from "@tanstack/react-router";
import { type ReactNode, type RefObject, useEffect, useRef } from "react";
import { Button } from "../components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "../components/ui/dialog";
import { Input } from "../components/ui/input";
import { Textarea } from "../components/ui/textarea";
import "./browse.css";

type CreationTarget = "project" | "subproject" | "package";
const firstField = 'input[name="name"]';

declare module "@tanstack/react-router" {
  interface HistoryState {
    creationProjectListAll?: unknown;
    focusAfterCreation?: CreationTarget;
  }
}

export function useCreationReturnFocus(
  page: RefObject<HTMLElement | null>,
  kind: "list" | "overview",
) {
  const target = useLocation({
    select: (location) => location.state.focusAfterCreation,
  });
  useEffect(() => {
    if (!target || (kind === "list") !== (target === "project")) return;
    // The destination mounts after the dialog is gone. Wait for the shell's
    // route-change focus before restoring the action (or a nearby fallback).
    const frame = requestAnimationFrame(() => {
      const root = page.current;
      const action = root?.querySelector<HTMLElement>(
        `[data-create-trigger="${target}"]`,
      );
      const destination =
        action ?? root?.querySelector<HTMLElement>("[data-create-return]");
      destination?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [kind, page, target]);
}

export function CreationDialog({
  title,
  description,
  busy,
  formId,
  onDismiss,
  children,
}: {
  title: string;
  description: string;
  busy: boolean;
  formId?: string;
  onDismiss: () => void;
  children: ReactNode;
}) {
  const popup = useRef<HTMLDivElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    document.title = `${title} – OBSR`;
  }, [title]);

  useEffect(() => {
    if (formId && document.activeElement === cancel.current) {
      // A direct entry can show the permission check before the form is ready.
      popup.current?.querySelector<HTMLInputElement>(firstField)?.focus();
    }
  }, [formId]);

  return (
    <Dialog
      open
      disablePointerDismissal
      onOpenChange={(open, event) => {
        if (open) return;
        if (busy) event.cancel();
        else onDismiss();
      }}
    >
      <DialogContent
        ref={popup}
        className="core-dialog create-dialog"
        initialFocus={() =>
          popup.current?.querySelector<HTMLInputElement>(firstField) ??
          cancel.current
        }
        finalFocus={false}
        showCloseButton={false}
      >
        <DialogHeader>
          <DialogTitle render={<h1 />}>{title}</DialogTitle>
          <DialogDescription className="core-muted">
            {description}
          </DialogDescription>
        </DialogHeader>
        <div className="create-dialog-body">{children}</div>
        <DialogFooter>
          <DialogClose
            ref={cancel}
            render={<Button type="button" variant="outline" />}
            disabled={busy}
          >
            Cancel
          </DialogClose>
          {formId && (
            <Button type="submit" form={formId} disabled={busy}>
              {busy ? "Creating…" : title}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function CreationMetadataFields({ formId }: { formId: string }) {
  return (
    <>
      <div className="create-field">
        <label htmlFor={`${formId}-title`}>Title</label>
        <Input id={`${formId}-title`} name="title" />
      </div>
      <div className="create-field">
        <label htmlFor={`${formId}-description`}>Description</label>
        <Textarea id={`${formId}-description`} name="description" rows={3} />
      </div>
    </>
  );
}
