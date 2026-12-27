SELECT page.unit, page.pn, page.layer, page.status::text, page.root_unit::text
FROM yocto_plans AS plan
LEFT JOIN yocto_targets AS target
    ON target.repository_id = plan.repository_id AND target.arch = plan.arch
    AND target.current_plan_id = plan.id
LEFT JOIN prpa_state AS state
    ON state.repository_id = target.repository_id AND state.arch = target.arch
    AND state.lastcheck -> 'yocto_plan_id' = to_jsonb(plan.id)
LEFT JOIN LATERAL (
    SELECT u.unit, u.pn, u.layer, state.packstatus -> 'packages' -> u.unit AS status,
           NULLIF(u.reason -> 'root_unit', 'null'::jsonb) AS root_unit
    FROM yocto_plan_units AS u
    WHERE u.plan_id = plan.id
        AND ($2::text IS NULL OR state.packstatus -> 'packages' -> u.unit -> 'code' = to_jsonb($2::text))
        AND ($3::text IS NULL OR u.reason -> 'root_unit' = to_jsonb($3::text))
        AND ($4::text IS NULL OR u.unit COLLATE "C" > $4)
    ORDER BY u.unit COLLATE "C"
    LIMIT $5
) AS page ON true
WHERE plan.id = $1
ORDER BY page.unit COLLATE "C";
