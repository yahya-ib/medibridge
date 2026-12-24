
window.SUPABASE_URL = "https://ocjzqzdlvhvgylprwftl.supabase.co";

window.SUPABASE_KEY = "YOUR_EXISTING_PUBLISHABLE_KEY";

if (!window.supabase) {
    throw new Error("Supabase library failed to load.");
}

window.mediBridgeSupabase = window.supabase.createClient(
    window.SUPABASE_URL,
    window.SUPABASE_KEY
);
