
window.SUPABASE_URL = "https://ocjzqzdlvhvgylprwftl.supabase.co";

window.SUPABASE_KEY = "PASTE_YOUR_PUBLISHABLE_KEY_HERE";

window.mediBridgeSupabase = window.supabase.createClient(
    window.SUPABASE_URL,
    window.SUPABASE_KEY
);
