import { useId } from "react";
import { Textarea } from "../../components/ui/textarea";
import "./source-pages.css";

type Props = {
  disabled?: boolean;
  value: string;
  onChange: (value: string) => void;
};

export function CommitMessageField({ disabled, value, onChange }: Props) {
  const id = useId();
  return (
    <div className="source-field">
      <label htmlFor={id}>Commit message</label>
      <Textarea
        id={id}
        name="comment"
        rows={3}
        required
        disabled={disabled}
        value={value}
        onChange={(event) => {
          const field = event.currentTarget;
          field.setCustomValidity(
            field.value && !field.value.trim() ? "Enter a commit message." : "",
          );
          onChange(field.value);
        }}
      />
    </div>
  );
}
