// Styled wrapper around Base UI Toast: https://base-ui.com/react/components/toast
import { Toast } from "@base-ui/react/toast";
import { XIcon } from "lucide-react";
import { Button } from "./button";

const useToastManager = Toast.useToastManager;

function ToastList() {
  const { toasts } = useToastManager();

  return toasts.map((toast) => (
    <Toast.Root
      key={toast.id}
      toast={toast}
      data-slot="toast"
      className="tw:pointer-events-auto tw:w-full tw:rounded-lg tw:border tw:border-border tw:bg-popover tw:text-popover-foreground tw:shadow-lg tw:focus-visible:outline-2 tw:focus-visible:outline-focus tw:data-limited:hidden tw:motion-safe:transition-opacity tw:motion-safe:data-starting-style:opacity-0 tw:motion-safe:data-ending-style:opacity-0"
    >
      <Toast.Content className="tw:flex tw:items-start tw:gap-3 tw:p-3">
        <div className="tw:flex tw:min-w-0 tw:flex-1 tw:flex-col tw:gap-1 tw:wrap-anywhere">
          <Toast.Title className="tw:m-0 tw:text-sm tw:font-medium" />
          <Toast.Description className="tw:m-0 tw:text-sm tw:text-muted-foreground" />
          {toast.actionProps && (
            <Toast.Action
              render={
                <Button className="tw:self-start" variant="outline" size="xs" />
              }
            />
          )}
        </div>
        <Toast.Close
          aria-label="Dismiss notification"
          render={<Button variant="ghost" size="icon-xs" />}
        >
          <XIcon aria-hidden="true" />
        </Toast.Close>
      </Toast.Content>
    </Toast.Root>
  ));
}

function ToastProvider({ children, ...props }: Toast.Provider.Props) {
  return (
    <Toast.Provider {...props}>
      {children}
      <Toast.Portal>
        <Toast.Viewport
          data-slot="toast-viewport"
          className="tw:pointer-events-none tw:fixed tw:inset-x-4 tw:bottom-[calc(1rem+var(--bottom-navigation-size))] tw:z-(--layer-toast) tw:flex tw:flex-col-reverse tw:items-end tw:gap-2 tw:focus-visible:outline-2 tw:focus-visible:outline-focus tw:sm:start-auto tw:sm:w-88"
        >
          <ToastList />
        </Toast.Viewport>
      </Toast.Portal>
    </Toast.Provider>
  );
}

export { ToastProvider, useToastManager };
