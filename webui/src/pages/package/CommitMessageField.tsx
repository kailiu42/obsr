import { useId } from "react";

type Props = {
  disabled?: boolean;
  value: string;
  onChange: (value: string) => void;
};

export function CommitMessageField({ disabled, value, onChange }: Props) {
  const id = useId();
  return (
    <>
      <label className="form-label" htmlFor={id}>
        Commit message
      </label>
      <textarea
        className="form-control"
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
    </>
  );
}
