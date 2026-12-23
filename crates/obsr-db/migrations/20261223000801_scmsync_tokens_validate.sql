SET LOCAL lock_timeout = '5s';

ALTER TABLE trigger_tokens
    VALIDATE CONSTRAINT trigger_tokens_operation_check,
    VALIDATE CONSTRAINT trigger_tokens_binding_check;

ALTER TABLE trigger_invocations
    VALIDATE CONSTRAINT trigger_invocations_target_check;
