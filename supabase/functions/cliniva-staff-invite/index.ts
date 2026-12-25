import { createClient } from "npm:@supabase/supabase-js@2.49.4";
const origin = "https://yahya-ib.github.io";
const redirectTo = origin + "/medibridge/dashboard.html";
const headers = {
  "Access-Control-Allow-Origin": origin,
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-supabase-client-platform, x-supabase-client-platform-version, x-supabase-client-runtime, x-supabase-client-runtime-version",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
};
const reply = (body: object, status = 200) => new Response(JSON.stringify(body), {status, headers});
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response(null, {status: 204, headers});
  if (req.method !== "POST") return reply({sent:false, message:"Method not allowed"}, 405);
  try {
    const token = req.headers.get("Authorization")?.match(/^Bearer\s+([^\s]+)$/i)?.[1];
    if (!token) return reply({sent:false,message:"Sign in first"},401);
    const url = Deno.env.get("SUPABASE_URL");
    const anon = Deno.env.get("SUPABASE_ANON_KEY") || JSON.parse(Deno.env.get("SUPABASE_PUBLISHABLE_KEYS") || "{}").default;
    const secret = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}").default;
    if (!url || !anon || !secret) return reply({sent:false,message:"Email service is not configured"},503);
    const options = {auth:{persistSession:false,autoRefreshToken:false}};
    const caller = createClient(url, anon, {...options,global:{headers:{Authorization:"Bearer "+token}}});
    const {data: identity,error: authError} = await caller.auth.getUser(token);
    if(authError || !identity.user || !identity.user.email_confirmed_at) return reply({sent:false,message:"Confirmed account required"},401);
    const {org,invite} = await req.json();
    const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
    if(typeof org!=="string" || typeof invite!=="string" || !uuid.test(org)||!uuid.test(invite)) return reply({sent:false,message:"Invalid request"},400);
    // RPC validates current role, invitation scope and rate limit using the caller's JWT.
    const target = await caller.rpc("cliniva_team",{p_action:"email_target",p_org:org,p_invite:invite});
    if(target.error || !target.data?.email) return reply({sent:false,message:"Invitation not eligible for email or retry limit reached"},403);
    const admin = createClient(url,secret,options);
    const invited = await admin.auth.admin.inviteUserByEmail(target.data.email,{redirectTo});
    if(invited.error) {
      // Existing confirmed accounts can sign in and accept the saved organisation invitation.
      if(["email_exists","user_already_exists"].includes(invited.error.code || "")) {
        const mail = createClient(url,anon,options);
        const result = await mail.auth.signInWithOtp({email:target.data.email,options:{shouldCreateUser:false,emailRedirectTo:redirectTo}});
        return result.error ? reply({sent:false,message:"Invitation saved, but automatic email was not sent. Share the dashboard link with the member."}) : reply({sent:true,message:"Sign-in email requested."});
      }
      return reply({sent:false,message:"Invitation saved, but Supabase did not send an email. Check email configuration or share the dashboard link with an existing account."});
    }
    return reply({sent:true,message:"Invitation email requested."});
  } catch {return reply({sent:false,message:"Email could not be sent. The saved invitation is unchanged."},500);}
});
