
window.SUPABASE_URL = "https://ocjzqzdlvhvgylprwftl.supabase.co";

window.SUPABASE_KEY = "sb_publishable_csOMd2nWZspqas6bZPqRXQ_P1N43UzY";

if (!window.supabase) {
    throw new Error("Supabase library failed to load.");
}

window.mediBridgeSupabase = window.supabase.createClient(
    window.SUPABASE_URL,
    window.SUPABASE_KEY
);
