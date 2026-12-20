import { useLocation } from "@tanstack/react-router";
import { useRef, useState } from "react";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "../../src/components/ui/alert-dialog";
import { Button } from "../../src/components/ui/button";
import {
  Dialog,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from "../../src/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "../../src/components/ui/dropdown-menu";
import { useToastManager } from "../../src/components/ui/toast";
import { HomePage as WelcomePage } from "../../src/pages/BuildPages";

function PortalExamples() {
  const { add } = useToastManager();
  const [reviewed, setReviewed] = useState(false);
  const [selected, setSelected] = useState(false);
  const notesTitle = useRef<HTMLHeadingElement>(null);

  return (
    <>
      <h1>Portal examples</h1>
      <div className="d-flex flex-wrap gap-2">
        <Button onClick={() => add({ title: "Example saved", timeout: 0 })}>
          Show notification
        </Button>
        <Dialog>
          <DialogTrigger render={<Button />}>Open review</DialogTrigger>
          <DialogContent initialFocus={notesTitle}>
            <DialogHeader>
              <DialogTitle ref={notesTitle} tabIndex={-1}>
                Review notes
              </DialogTitle>
              <DialogDescription>
                Review the notes before marking them as read.
              </DialogDescription>
            </DialogHeader>
            <ol>
              {Array.from({ length: 50 }, (_, i) => (
                <li key={i}>Review note {i + 1}</li>
              ))}
            </ol>
            <DialogFooter>
              <DialogClose
                render={<Button />}
                onClick={() => setReviewed(true)}
              >
                Mark all as read
              </DialogClose>
            </DialogFooter>
          </DialogContent>
        </Dialog>
        <Dialog>
          <DialogTrigger render={<Button />}>Open actions</DialogTrigger>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Example actions</DialogTitle>
              <DialogDescription>
                Choose a menu action or open a confirmation.
              </DialogDescription>
            </DialogHeader>
            <div>
              <DropdownMenu modal={false}>
                <DropdownMenuTrigger render={<Button />}>
                  Actions menu
                </DropdownMenuTrigger>
                <DropdownMenuContent>
                  <DropdownMenuItem onClick={() => setSelected(true)}>
                    Select example
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
            <p>{selected ? "Example selected" : "No example selected"}</p>
            <div>
              <AlertDialog>
                <AlertDialogTrigger render={<Button />}>
                  Open confirmation
                </AlertDialogTrigger>
                <AlertDialogContent>
                  <AlertDialogHeader>
                    <AlertDialogTitle>Confirm example</AlertDialogTitle>
                    <AlertDialogDescription>
                      Cancel to return to the example actions.
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogCancel>Cancel</AlertDialogCancel>
                  </AlertDialogFooter>
                </AlertDialogContent>
              </AlertDialog>
            </div>
          </DialogContent>
        </Dialog>
      </div>
      {reviewed && <p>All notes read</p>}
    </>
  );
}

export function HomePage() {
  const enabled = useLocation({
    select: ({ searchStr }) =>
      new URLSearchParams(searchStr).has("portal-examples"),
  });
  return enabled ? <PortalExamples /> : <WelcomePage />;
}
