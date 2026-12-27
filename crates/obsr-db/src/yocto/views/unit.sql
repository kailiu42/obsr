SELECT u.unit, u.pn, u.layer, u.recipe_path, u.appends::text, u.signature, u.reason::text,
       (state.packstatus -> 'packages' -> u.unit)::text AS status,
       result.last_success_signature
FROM yocto_plan_units AS u
JOIN yocto_plans AS plan ON plan.id = u.plan_id
LEFT JOIN yocto_targets AS target
    ON target.repository_id = plan.repository_id AND target.arch = plan.arch
    AND target.current_plan_id = plan.id
LEFT JOIN prpa_state AS state
    ON state.repository_id = target.repository_id AND state.arch = target.arch
    AND state.lastcheck -> 'yocto_plan_id' = to_jsonb(plan.id)
LEFT JOIN yocto_unit_results AS result
    ON result.repository_id = state.repository_id AND result.arch = state.arch
    AND result.unit = u.unit
WHERE u.plan_id = $1 AND u.unit = $2;
