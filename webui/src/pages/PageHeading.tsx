import { useEffect } from "react";

export function PageHeading({ title }: { title: string }) {
  useEffect(() => {
    document.title = `${title} – OBSR`;
  }, [title]);

  return <h1>{title}</h1>;
}
