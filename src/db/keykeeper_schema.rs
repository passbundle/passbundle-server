// Keykeeper's own tables, kept apart from upstream's schema.rs so upstream
// merges stay clean. See the keykeeper_msp migrations.

table! {
    msps (uuid) {
        uuid -> Text,
        name -> Text,
        created_at -> Timestamp,
    }
}

table! {
    msp_staff (msp_uuid, user_uuid) {
        msp_uuid -> Text,
        user_uuid -> Text,
        role -> Integer,
        created_at -> Timestamp,
        all_clients -> Bool,
        client_access -> Nullable<Text>,
        install_commands -> Bool,
        script_access -> Bool,
    }
}

table! {
    msp_clients (org_uuid) {
        org_uuid -> Text,
        msp_uuid -> Text,
        created_at -> Timestamp,
        preset -> Nullable<Text>,
        enrollment_token -> Nullable<Text>,
        enrollment_token_created_at -> Nullable<Timestamp>,
        everyone_collection -> Nullable<Text>,
        templates_collection -> Nullable<Text>,
        enrollment_secret -> Nullable<Text>,
        enrollment_token_hash -> Nullable<Text>,
        client_seal -> Nullable<Text>,
        joined_with_code -> Bool,
        client_pays -> Bool,
    }
}

table! {
    msp_link_codes (uuid) {
        uuid -> Text,
        msp_uuid -> Text,
        selector -> Text,
        code_hash -> Text,
        label -> Nullable<Text>,
        created_by_uuid -> Nullable<Text>,
        created_by_email -> Text,
        created_at -> Timestamp,
        expires_at -> Timestamp,
    }
}

table! {
    msp_enrollment_joins (membership_uuid) {
        membership_uuid -> Text,
        org_uuid -> Text,
        joined_at -> Timestamp,
        proof -> Nullable<Text>,
    }
}

table! {
    msp_memberships (membership_uuid) {
        membership_uuid -> Text,
        msp_uuid -> Text,
    }
}

table! {
    msp_events (uuid) {
        uuid -> Text,
        msp_uuid -> Text,
        created_at -> Timestamp,
        event -> Text,
        actor_uuid -> Nullable<Text>,
        actor_email -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        org_name -> Nullable<Text>,
        target_email -> Nullable<Text>,
        detail -> Nullable<Text>,
        ip -> Nullable<Text>,
    }
}

table! {
    msp_invites (uuid) {
        uuid -> Text,
        msp_uuid -> Text,
        email -> Text,
        role -> Integer,
        token -> Text,
        invited_by_email -> Text,
        created_at -> Timestamp,
        access -> Nullable<Text>,
    }
}

table! {
    membership_permissions (membership_uuid) {
        membership_uuid -> Text,
        permissions -> Text,
    }
}

table! {
    msp_staff_clients (msp_uuid, user_uuid, org_uuid) {
        msp_uuid -> Text,
        user_uuid -> Text,
        org_uuid -> Text,
    }
}

table! {
    msp_staff_client_roles (msp_uuid, user_uuid, org_uuid) {
        msp_uuid -> Text,
        user_uuid -> Text,
        org_uuid -> Text,
        client_access -> Nullable<Text>,
    }
}

table! {
    msp_policies (msp_uuid, atype) {
        msp_uuid -> Text,
        atype -> Integer,
        enabled -> Bool,
        data -> Text,
        required -> Bool,
    }
}

table! {
    msp_required_had_own (msp_uuid, atype, org_uuid) {
        msp_uuid -> Text,
        atype -> Integer,
        org_uuid -> Text,
    }
}

table! {
    msp_templates (msp_uuid, template_id) {
        msp_uuid -> Text,
        template_id -> Text,
        source_cipher_uuid -> Text,
        all_clients -> Bool,
        created_at -> Timestamp,
    }
}

table! {
    msp_template_clients (msp_uuid, template_id, org_uuid) {
        msp_uuid -> Text,
        template_id -> Text,
        org_uuid -> Text,
    }
}

table! {
    msp_template_copies (org_uuid, template_id) {
        org_uuid -> Text,
        template_id -> Text,
        cipher_uuid -> Text,
        source_revision -> Text,
    }
}

table! {
    org_joining (org_uuid) {
        org_uuid -> Text,
        auto_confirm -> Bool,
        invite_hours -> Integer,
    }
}

table! {
    msp_joining (msp_uuid) {
        msp_uuid -> Text,
        auto_confirm -> Bool,
        invite_hours -> Integer,
    }
}

table! {
    enrollment_domains (org_uuid) {
        org_uuid -> Text,
        domains -> Text,
    }
}

table! {
    org_setups (org_uuid) {
        org_uuid -> Text,
        created_at -> Timestamp,
        preset -> Nullable<Text>,
        enrollment_token -> Nullable<Text>,
        enrollment_token_created_at -> Nullable<Timestamp>,
        everyone_collection -> Nullable<Text>,
        enrollment_secret -> Nullable<Text>,
        enrollment_token_hash -> Nullable<Text>,
    }
}

table! {
    join_seals (org_uuid, email, kind) {
        org_uuid -> Text,
        email -> Text,
        kind -> Text,
        seal -> Text,
    }
}

table! {
    joining_seals (org_uuid) {
        org_uuid -> Text,
        seal -> Text,
    }
}

table! {
    site_fixes (uuid) {
        uuid -> Text,
        host -> Text,
        field_id -> Text,
        field_name -> Text,
        field_label -> Text,
        fill -> Text,
        reporters -> Integer,
        first_seen -> Timestamp,
        last_seen -> Timestamp,
        approved_at -> Nullable<Timestamp>,
    }
}

table! {
    site_fix_reporters (fix_uuid, reporter_hash) {
        fix_uuid -> Text,
        reporter_hash -> Text,
    }
}

table! {
    site_problems (uuid) {
        uuid -> Text,
        host -> Text,
        fields -> Text,
        note -> Nullable<Text>,
        created_at -> Timestamp,
    }
}

table! {
    msp_site_fix_reports (uuid) {
        uuid -> Text,
        msp_uuid -> Text,
        host -> Text,
        field_id -> Text,
        field_name -> Text,
        field_label -> Text,
        fill -> Text,
        reporter_email -> Text,
        created_at -> Timestamp,
    }
}

table! {
    msp_site_rules (uuid) {
        uuid -> Text,
        msp_uuid -> Text,
        host -> Text,
        field_id -> Text,
        field_name -> Text,
        field_label -> Text,
        fill -> Text,
        created_at -> Timestamp,
    }
}

table! {
    keykeeper_secrets (name) {
        name -> Text,
        value -> Text,
    }
}

table! {
    script_tokens (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        name -> Text,
        created_by -> Text,
        created_at -> Timestamp,
        expires_at -> Timestamp,
        revoked_at -> Nullable<Timestamp>,
        auth_hash -> Text,
        networks -> Text,
        sealed_key -> Text,
        last_used_at -> Nullable<Timestamp>,
        last_used_ip -> Nullable<Text>,
    }
}

table! {
    script_grants (token_uuid, cipher_uuid) {
        token_uuid -> Text,
        cipher_uuid -> Text,
        copy -> Text,
        revision -> Text,
        sealed_spec -> Text,
    }
}

table! {
    script_reads (uuid) {
        uuid -> Text,
        token_uuid -> Text,
        cipher_uuid -> Nullable<Text>,
        read_at -> Timestamp,
        ip -> Text,
        allowed -> Bool,
        reason -> Text,
    }
}

table! {
    keykeeper_user_settings (user_uuid) {
        user_uuid -> Text,
        data -> Text,
        revision_date -> Timestamp,
    }
}

table! {
    keykeeper_cipher_versions (uuid) {
        uuid -> Text,
        cipher_uuid -> Text,
        atype -> Integer,
        akey -> Nullable<Text>,
        name -> Text,
        notes -> Nullable<Text>,
        fields -> Nullable<Text>,
        data -> Text,
        password_history -> Nullable<Text>,
        reprompt -> Nullable<Integer>,
        size -> Integer,
        revision_date -> Timestamp,
        saved_by -> Nullable<Text>,
        replaced_at -> Timestamp,
        replaced_by -> Nullable<Text>,
    }
}

table! {
    keykeeper_cipher_saves (cipher_uuid) {
        cipher_uuid -> Text,
        saved_by -> Nullable<Text>,
        saved_at -> Timestamp,
    }
}

table! {
    keykeeper_users_collections (user_uuid, collection_uuid) {
        user_uuid -> Text,
        collection_uuid -> Text,
        read_only -> Bool,
        hide_passwords -> Bool,
        manage -> Bool,
        can_create -> Bool,
        can_delete -> Bool,
        can_export -> Bool,
        can_share -> Bool,
        can_print -> Bool,
        can_view_history -> Bool,
    }
}

table! {
    keykeeper_collections_groups (collections_uuid, groups_uuid) {
        collections_uuid -> Text,
        groups_uuid -> Text,
        read_only -> Bool,
        hide_passwords -> Bool,
        manage -> Bool,
        can_create -> Bool,
        can_delete -> Bool,
        can_export -> Bool,
        can_share -> Bool,
        can_print -> Bool,
        can_view_history -> Bool,
    }
}

table! {
    scim_tokens (org_uuid) {
        org_uuid -> Text,
        token_hash -> Text,
        created_by -> Text,
        created_at -> Timestamp,
        last_used_at -> Nullable<Timestamp>,
        last_used_ip -> Nullable<Text>,
        created_by_user -> Nullable<Text>,
    }
}

table! {
    scim_users (membership_uuid) {
        membership_uuid -> Text,
        org_uuid -> Text,
        user_name -> Text,
        user_name_key -> Text,
        external_id -> Nullable<Text>,
        attributes -> Text,
        provisioned -> Bool,
        turned_off -> Bool,
        refused_off_at -> Nullable<Timestamp>,
        created_at -> Timestamp,
        updated_at -> Timestamp,
    }
}

table! {
    scim_groups (group_uuid) {
        group_uuid -> Text,
        org_uuid -> Text,
        created_at -> Timestamp,
    }
}

table! {
    event_destinations (uuid) {
        uuid -> Text,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        name -> Text,
        kind -> Text,
        settings -> Text,
        secrets -> Text,
        shown_target -> Text,
        enabled -> Bool,
        paused_reason -> Nullable<Text>,
        failures -> Integer,
        failing_since -> Nullable<Timestamp>,
        last_success_at -> Nullable<Timestamp>,
        last_error -> Nullable<Text>,
        last_error_at -> Nullable<Timestamp>,
        dropped -> Integer,
        lease_until -> Nullable<Timestamp>,
        created_at -> Timestamp,
        updated_at -> Timestamp,
        retry_at -> Nullable<Timestamp>,
        notified_at -> Nullable<Timestamp>,
        queued -> Integer,
        created_by -> Nullable<Text>,
        slow_count -> Integer,
        next_due_at -> Nullable<Timestamp>,
    }
}

table! {
    event_deliveries (destination_uuid, event_uuid) {
        destination_uuid -> Text,
        event_uuid -> Text,
        payload -> Text,
        created_at -> Timestamp,
        attempts -> Integer,
        next_attempt_at -> Timestamp,
        priority -> Integer,
        merge_key -> Nullable<Text>,
        source -> Nullable<Text>,
    }
}

table! {
    keykeeper_sso (org_uuid) {
        org_uuid -> Text,
        enabled -> Bool,
        identifier -> Text,
        tenant_id -> Text,
        client_id -> Text,
        client_secret -> Nullable<Text>,
        secret_set_at -> Nullable<Timestamp>,
        updated_by -> Text,
        created_at -> Timestamp,
        updated_at -> Timestamp,
    }
}

table! {
    keykeeper_sso_domains (uuid) {
        uuid -> Text,
        org_uuid -> Text,
        domain -> Text,
        txt_token -> Text,
        created_by -> Text,
        created_at -> Timestamp,
        verified_at -> Nullable<Timestamp>,
        last_checked_at -> Nullable<Timestamp>,
    }
}

table! {
    keykeeper_sso_links (org_uuid, tenant_id, object_id) {
        org_uuid -> Text,
        tenant_id -> Text,
        object_id -> Text,
        user_uuid -> Text,
        email -> Text,
        created_at -> Timestamp,
        last_used_at -> Nullable<Timestamp>,
    }
}

table! {
    keykeeper_sso_auth (state_hash) {
        state_hash -> Text,
        org_uuid -> Text,
        client_id -> Text,
        redirect_uri -> Text,
        client_state -> Text,
        client_challenge -> Text,
        nonce -> Text,
        code_verifier -> Text,
        binding_hash -> Text,
        code_hash -> Nullable<Text>,
        link_user_uuid -> Nullable<Text>,
        link_session -> Nullable<Text>,
        identity -> Nullable<Text>,
        error -> Nullable<Text>,
        created_at -> Timestamp,
        returned_at -> Nullable<Timestamp>,
    }
}

table! {
    keykeeper_sso_link_tickets (ticket_hash) {
        ticket_hash -> Text,
        user_uuid -> Text,
        org_uuid -> Nullable<Text>,
        binding_hash -> Text,
        session_ref -> Text,
        created_at -> Timestamp,
    }
}

table! {
    keykeeper_sso_link_sessions (session_hash) {
        session_hash -> Text,
        user_uuid -> Text,
        org_uuid -> Text,
        created_at -> Timestamp,
    }
}

table! {
    org_admin_two_step (org_uuid) {
        org_uuid -> Text,
        required -> Bool,
        everyone -> Bool,
    }
}

table! {
    org_password_change (org_uuid) {
        org_uuid -> Text,
        allowed -> Bool,
    }
}

table! {
    org_browser_autofill (org_uuid) {
        org_uuid -> Text,
        mode -> Text,
    }
}

// Asking again before a passkey sign-in (keykeeper_passkey_ask_again): a
// person's, with their chosen sites encrypted, and an organization's.
table! {
    user_passkey_ask_again (user_uuid) {
        user_uuid -> Text,
        mode -> Text,
        sites -> Text,
    }
}

table! {
    org_passkey_ask_again (org_uuid) {
        org_uuid -> Text,
        mode -> Text,
        sites -> Text,
    }
}

table! {
    msp_staff_two_step (msp_uuid) {
        msp_uuid -> Text,
        required -> Bool,
    }
}

table! {
    two_step_setup_sessions (session_hash) {
        session_hash -> Text,
        user_uuid -> Text,
        device_type -> Integer,
        created_at -> Timestamp,
    }
}

table! {
    two_step_nudge_dismissals (user_uuid) {
        user_uuid -> Text,
        dismissed_at -> Timestamp,
    }
}

table! {
    unaccepted_memberships (membership_uuid) {
        membership_uuid -> Text,
    }
}

table! {
    revoked_until_accepted (membership_uuid) {
        membership_uuid -> Text,
    }
}

table! {
    removed_members (org_uuid, user_uuid) {
        org_uuid -> Text,
        user_uuid -> Text,
        removed_at -> Timestamp,
        msp_uuid -> Nullable<Text>,
        revoked -> Bool,
        with_msp -> Bool,
        email_hash -> Nullable<Text>,
    }
}

table! {
    msp_client_seats (msp_uuid, org_uuid, day) {
        msp_uuid -> Text,
        org_uuid -> Text,
        day -> Text,
        seats -> Integer,
        org_name -> Text,
        own_company -> Bool,
        in_effect -> Bool,
    }
}

// An MSP's own company (DESIGN.md, "An MSP's own company").
table! {
    msp_own_company (msp_uuid) {
        msp_uuid -> Text,
        org_uuid -> Text,
    }
}

table! {
    keykeeper_member_health (user_uuid) {
        user_uuid -> Text,
        logins -> Integer,
        weak -> Integer,
        reused -> Integer,
        exposed -> Nullable<Integer>,
        exposed_checked_at -> Nullable<Timestamp>,
        reported_at -> Timestamp,
    }
}

table! {
    new_device_checks (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        device_uuid -> Text,
        device_type -> Integer,
        device_name -> Text,
        ip -> Text,
        token_hash -> Text,
        number -> Integer,
        created_at -> Timestamp,
        expires_at -> Timestamp,
        approved_at -> Nullable<Timestamp>,
        approved_how -> Nullable<Text>,
        approved_by -> Nullable<Text>,
        denied_at -> Nullable<Timestamp>,
        denied_why -> Nullable<Text>,
        email_after -> Nullable<Timestamp>,
        code_hash -> Nullable<Text>,
        code_sends -> Integer,
        code_tries -> Integer,
        used_at -> Nullable<Timestamp>,
    }
}

table! {
    known_device_tokens (user_uuid, device_uuid) {
        user_uuid -> Text,
        device_uuid -> Text,
        token_hash -> Text,
        created_at -> Timestamp,
    }
}

table! {
    sessions_ended (user_uuid) {
        user_uuid -> Text,
        ended_at -> Timestamp,
    }
}

table! {
    org_member_health (org_uuid) {
        org_uuid -> Text,
        enabled -> Bool,
    }
}

table! {
    plan_notices (plan_uuid, notice, about) {
        plan_uuid -> Text,
        notice -> Text,
        about -> Timestamp,
        sent_at -> Timestamp,
    }
}

table! {
    plans (uuid) {
        uuid -> Text,
        user_uuid -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        plan -> Text,
        free_until -> Nullable<Timestamp>,
        free_why -> Nullable<Text>,
        standing -> Text,
        until -> Nullable<Timestamp>,
        renews -> Bool,
        billed -> Text,
        set_by -> Text,
        provider -> Nullable<Text>,
        provider_customer -> Nullable<Text>,
        provider_subscription -> Nullable<Text>,
        checked_at -> Nullable<Timestamp>,
        updated_at -> Timestamp,
    }
}

table! {
    billing_events (provider, event_id) {
        provider -> Text,
        event_id -> Text,
        pending_customer -> Nullable<Text>,
        received_at -> Timestamp,
    }
}

table! {
    billing_customers (provider, customer) {
        provider -> Text,
        customer -> Text,
        user_uuid -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        created_at -> Timestamp,
    }
}

table! {
    org_seats (org_uuid, day) {
        org_uuid -> Text,
        day -> Text,
        seats -> Integer,
        in_effect -> Bool,
    }
}

table! {
    plan_invoices (uuid) {
        uuid -> Text,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        month -> Text,
        plan -> Text,
        seat_days -> BigInt,
        free_days -> Integer,
        days_in_month -> Integer,
        prorated -> BigInt,
        price_cents -> BigInt,
        amount_cents -> BigInt,
        currency -> Text,
        provider -> Text,
        provider_customer -> Text,
        provider_invoice -> Nullable<Text>,
        created_at -> Timestamp,
        sent_at -> Nullable<Timestamp>,
        own_free_seat_days -> BigInt,
        ended_days -> Integer,
    }
}

// A family's invite link (DESIGN.md, "A family's invite link").
table! {
    family_links (org_uuid) {
        org_uuid -> Text,
        token_hash -> Nullable<Text>,
        sealed -> Text,
        automatic -> Bool,
        expires_at -> Nullable<Timestamp>,
        made_by -> Nullable<Text>,
        made_at -> Timestamp,
        collection_uuid -> Nullable<Text>,
    }
}

table! {
    family_link_joins (membership_uuid) {
        membership_uuid -> Text,
        org_uuid -> Text,
        proof -> Nullable<Text>,
        automatic -> Bool,
        joined_at -> Timestamp,
    }
}

table! {
    legacy_contact_suggestions (user_uuid) {
        user_uuid -> Text,
        dismissed_at -> Timestamp,
    }
}

// The plans' clock forgets what it noted about plans that are gone in one
// statement, with the plans in a subquery (keykeeper_plan_clock.rs,
// forget_gone).
allow_tables_to_appear_in_same_query!(plans, plan_notices);
allow_tables_to_appear_in_same_query!(msp_own_company, msp_clients);

table! {
    push_endpoints (user_uuid, device_uuid) {
        user_uuid -> Text,
        device_uuid -> Text,
        endpoint -> Text,
        public_key -> Text,
        auth -> Text,
        created_at -> Timestamp,
    }
}

// Files whose upload hasn't finished, and ones whose refused upload the
// server cancelled (keykeeper_attachment_uploads).
table! {
    attachment_uploads (attachment_id) {
        attachment_id -> Text,
        cipher_uuid -> Text,
        user_uuid -> Text,
        created_at -> Timestamp,
        cancelled_at -> Nullable<Timestamp>,
    }
}

// Getting back into a personal account, its first part (DESIGN.md, "What the
// server stores and answers"; src/db/models/keykeeper_recovery.rs).
table! {
    keykeeper_recovery_codes (user_uuid) {
        user_uuid -> Text,
        proof_hash -> Text,
        wrap -> Text,
        created_at -> Timestamp,
    }
}

table! {
    keykeeper_recovery_settings (user_uuid) {
        user_uuid -> Text,
        code_hours -> Integer,
        code_lowered_hours -> Nullable<Integer>,
        code_lowered_from -> Nullable<Timestamp>,
        second_step_hours -> Integer,
        second_step_lowered_hours -> Nullable<Integer>,
        second_step_lowered_from -> Nullable<Timestamp>,
        helper_hours -> Integer,
        helper_lowered_hours -> Nullable<Integer>,
        helper_lowered_from -> Nullable<Timestamp>,
    }
}

table! {
    keykeeper_recovery_requests (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        kind -> Text,
        state -> Text,
        started_by_policy -> Bool,
        device_uuid -> Nullable<Text>,
        device_type -> Nullable<Integer>,
        device_name -> Nullable<Text>,
        device_session_hash -> Nullable<Text>,
        ip -> Text,
        token_hash -> Nullable<Text>,
        email_code_hash -> Nullable<Text>,
        email_code_expires_at -> Nullable<Timestamp>,
        email_code_sends -> Integer,
        email_code_tries -> Integer,
        second_step -> Text,
        second_step_misses -> Integer,
        created_at -> Timestamp,
        started_at -> Nullable<Timestamp>,
        ends_at -> Nullable<Timestamp>,
        code_wait_hours -> Nullable<Integer>,
        second_step_wait_hours -> Nullable<Integer>,
        helper_wait_hours -> Nullable<Integer>,
        approved_at -> Nullable<Timestamp>,
        approved_by -> Nullable<Text>,
        released_at -> Nullable<Timestamp>,
        canceled_at -> Nullable<Timestamp>,
        canceled_by -> Nullable<Text>,
        finished_at -> Nullable<Timestamp>,
        cancel_token_hash -> Nullable<Text>,
        new_password -> Nullable<Text>,
        reminder_token_hash -> Nullable<Text>,
        released_token_hash -> Nullable<Text>,
        reminder_reserved_at -> Nullable<Timestamp>,
        reminder_sent_at -> Nullable<Timestamp>,
        not_me_open -> Bool,
        not_me_answered -> Bool,
    }
}

table! {
    keykeeper_recovery_sessions (token_hash) {
        token_hash -> Text,
        request_uuid -> Text,
        challenge -> Text,
        expires_at -> Timestamp,
    }
}

table! {
    keykeeper_recovery_challenges (challenge) {
        challenge -> Text,
        user_uuid -> Text,
        device_uuid -> Text,
        purpose -> Text,
        expires_at -> Timestamp,
    }
}

table! {
    keykeeper_recovery_attempts (user_uuid, day) {
        user_uuid -> Text,
        day -> Text,
        second_step_misses -> Integer,
    }
}

table! {
    keykeeper_sign_in_history (uuid) {
        uuid -> Text,
        user_uuid -> Text,
        created_at -> Timestamp,
        device_uuid -> Text,
        device_type -> Integer,
        device_name -> Text,
        how -> Text,
        ip -> Text,
        second_step -> Nullable<Text>,
    }
}

table! {
    keykeeper_device_sessions (user_uuid, device_uuid, session_hash) {
        user_uuid -> Text,
        device_uuid -> Text,
        session_hash -> Text,
        kind -> Text,
        approved_by -> Nullable<Text>,
        started_at -> Timestamp,
    }
}

table! {
    keykeeper_device_proofs (user_uuid, device_uuid, proved_at) {
        user_uuid -> Text,
        device_uuid -> Text,
        proved_at -> Timestamp,
        kind -> Text,
    }
}

table! {
    keykeeper_not_me_tokens (token_hash) {
        token_hash -> Text,
        user_uuid -> Text,
        sign_in_uuid -> Text,
        expires_at -> Timestamp,
    }
}

table! {
    keykeeper_account_recovery (user_uuid) {
        user_uuid -> Text,
        strict -> Bool,
        strict_passkey_only -> Bool,
        signing_key -> Nullable<Text>,
        must_change_password -> Bool,
        second_step_worked_at -> Nullable<Timestamp>,
        server_sent_email -> Nullable<Bool>,
        second_step_set_up_at -> Nullable<Timestamp>,
        helper_list -> Nullable<Text>,
        helper_list_counter -> BigInt,
    }
}

table! {
    keykeeper_recovery_job (id) {
        id -> Integer,
        ran_at -> Timestamp,
    }
}

table! {
    keykeeper_helper_keys (helper_uuid, device_uuid) {
        helper_uuid -> Text,
        device_uuid -> Text,
        public_key -> Text,
        created_at -> Timestamp,
    }
}

table! {
    keykeeper_recovery_helpers (uuid) {
        uuid -> Text,
        person_uuid -> Text,
        invited_email -> Nullable<Text>,
        helper_uuid -> Nullable<Text>,
        device_uuid -> Nullable<Text>,
        kind -> Text,
        org_uuid -> Nullable<Text>,
        status -> Text,
        helper_half_wrap -> Nullable<Text>,
        server_half_sealed -> Nullable<Text>,
        approval_key_sealed -> Nullable<Text>,
        key_wrap -> Nullable<Text>,
        pin -> Nullable<Text>,
        confirmed_key_sha256 -> Nullable<Text>,
        last_check_in -> Nullable<Timestamp>,
        needs_new_halves -> Bool,
        round -> Integer,
        commitment -> Nullable<Text>,
        comparison_key -> Nullable<Text>,
        helper_nonce -> Nullable<Text>,
        person_nonce -> Nullable<Text>,
        started_at -> Nullable<Timestamp>,
        ended -> Bool,
    }
}

table! {
    keykeeper_helper_challenges (entry_uuid) {
        entry_uuid -> Text,
        challenge -> Text,
        expires_at -> Timestamp,
    }
}

table! {
    keykeeper_family_helper_choices (user_uuid, org_uuid) {
        user_uuid -> Text,
        org_uuid -> Text,
        opted_out -> Bool,
    }
}

table! {
    keykeeper_helper_requests (request_uuid) {
        request_uuid -> Text,
        parent_uuid -> Nullable<Text>,
        pending -> Nullable<Text>,
        expires_at -> Nullable<Timestamp>,
        public_key -> Text,
        round -> Integer,
        hand_off -> Nullable<Text>,
    }
}

table! {
    keykeeper_helper_handles (request_uuid, handle) {
        request_uuid -> Text,
        handle -> Text,
        helper_uuid -> Text,
        device_uuid -> Text,
        dropped -> Bool,
    }
}

table! {
    keykeeper_helper_rounds (request_uuid, round) {
        request_uuid -> Text,
        round -> Integer,
        commitment -> Text,
        asker_nonce -> Nullable<Text>,
        helper_nonce -> Nullable<Text>,
        entry_uuid -> Nullable<Text>,
        handle -> Nullable<Text>,
        opened_at -> Nullable<Timestamp>,
        ended -> Bool,
    }
}

// Perks, perk codes, referral codes, and the price lock (keykeeper_perks).
table! {
    perk_codes (uuid) {
        uuid -> Text,
        code -> Text,
        perk -> Text,
        use_limit -> Integer,
        uses -> Integer,
        enabled -> Bool,
        note -> Nullable<Text>,
        created_at -> Timestamp,
        updated_at -> Timestamp,
    }
}

table! {
    perks (uuid) {
        uuid -> Text,
        user_uuid -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        covers_org -> Nullable<Text>,
        perk -> Text,
        source -> Text,
        code_uuid -> Nullable<Text>,
        code -> Nullable<Text>,
        note -> Nullable<Text>,
        granted_at -> Timestamp,
        ends_at -> Nullable<Timestamp>,
        locked_plan -> Nullable<Text>,
        locked_price -> Nullable<Text>,
        locked_amount_cents -> Nullable<BigInt>,
        locked_currency -> Nullable<Text>,
        locked_interval -> Nullable<Text>,
        locked_at -> Nullable<Timestamp>,
    }
}

table! {
    referral_codes (code) {
        code -> Text,
        user_uuid -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        created_at -> Timestamp,
    }
}

table! {
    referrals (user_uuid) {
        user_uuid -> Text,
        ref_user -> Nullable<Text>,
        ref_org -> Nullable<Text>,
        ref_msp -> Nullable<Text>,
        code -> Text,
        share_percent -> Integer,
        created_at -> Timestamp,
    }
}

table! {
    referral_rates (uuid) {
        uuid -> Text,
        share_percent -> Integer,
        set_at -> Timestamp,
    }
}

table! {
    plan_payments (uuid) {
        uuid -> Text,
        user_uuid -> Nullable<Text>,
        org_uuid -> Nullable<Text>,
        msp_uuid -> Nullable<Text>,
        plan -> Text,
        provider -> Text,
        subscription -> Text,
        period_start -> Timestamp,
        amount_cents -> BigInt,
        currency -> Text,
        recorded_at -> Timestamp,
    }
}
