-- PeSIT pull: a file freightctl read from a partner's PeSIT server
-- (SELECT/READ, freightctl the requester) is kept like a received one,
-- under its own profile: the requester is freightctl, the server the
-- partner, and the file name the partner's (/-separated segments). The
-- guard is otherwise unchanged: exact custody, publication or hold,
-- journal, authority and delivery-note key.
CREATE OR REPLACE FUNCTION freightctl_pesit_inbound_guard() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE f files%ROWTYPE; original jsonb; accepted jsonb; b jsonb; held boolean; length integer; transfer bigint; articles bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'PeSIT inbound file is immutable' USING ERRCODE='23514'; END IF;
 b:=NEW.evidence->'binding';
 SELECT * INTO f FROM files WHERE (tenant_id,partner_id,file_id)=(NEW.tenant_id,NEW.partner_id,NEW.file_id);
 SELECT payload INTO original FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,f.accepted_event_id,NEW.actor_id,NEW.file_id,'FileAccepted');
 SELECT payload INTO accepted FROM events WHERE (tenant_id,partner_id,event_id,actor_id,resource_id,kind)=
   (NEW.tenant_id,NEW.partner_id,NEW.event_id,NEW.actor_id,NEW.file_id,'PeSITInboundAccepted');
 held:=f.policy<>'integrity-only-v1';
 IF NOT freightctl_as4_inbound_authority(NEW.tenant_id,NEW.partner_id,NEW.actor_id,b->>'authority_revision')
 THEN RAISE EXCEPTION 'PeSIT inbound requires current scoped write authority' USING ERRCODE='42501'; END IF;
 length:=CASE WHEN jsonb_typeof(b->'article_length')='number' THEN (b->>'article_length')::integer END;
 transfer:=CASE WHEN jsonb_typeof(b->'transfer_id')='number' THEN (b->>'transfer_id')::bigint END;
 articles:=CASE WHEN jsonb_typeof(b->'articles')='number' THEN (b->>'articles')::bigint END;
 IF f.file_id IS NULL OR accepted IS DISTINCT FROM NEW.evidence OR original IS NULL OR original->'pesit_receive' IS DISTINCT FROM b
  OR original->>'storage_id' IS DISTINCT FROM b->>'storage_id' OR original->>'request_key' IS DISTINCT FROM NEW.request_key
  OR NOT EXISTS(SELECT 1 FROM idempotency i WHERE (i.tenant_id,i.partner_id,i.actor_id,i.file_id,i.request_key,i.request_hash)=
   (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id,NEW.request_key,original->>'request_hash'))
  OR NEW.evidence-ARRAY['binding','file','held']<>'{}'::jsonb
  OR NEW.evidence->'file' IS DISTINCT FROM jsonb_build_object('id',f.file_id,'size_bytes',f.size_bytes,'sha256',f.sha256,'policy',f.policy,'accepted_event_id',f.accepted_event_id)
  OR NEW.evidence->'held' IS DISTINCT FROM to_jsonb(held)
  OR f.size_bytes<1
  OR coalesce(b->>'profile','') NOT IN ('freightctl-pesit-receive-tls-v1','freightctl-pesit-pull-tls-v1')
  OR (b-ARRAY['profile','server_id','requester_id','file_name','file_type','transfer_id','created','data_code',
    'article_format','article_length','articles','payload_sha256','virtual_path','storage_id','authority_revision'])<>'{}'::jsonb
  OR NOT (freightctl_pesit_text(b->>'server_id',24) AND freightctl_pesit_text(b->>'requester_id',24))
  OR b->>'server_id'=b->>'requester_id'
  OR (b->>'profile'='freightctl-pesit-receive-tls-v1' AND coalesce(b->>'file_name','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,75}$')
  OR (b->>'profile'='freightctl-pesit-pull-tls-v1' AND (coalesce(b->>'file_name','') !~ '^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$' OR length(b->>'file_name')>76))
  OR jsonb_typeof(b->'file_type') IS DISTINCT FROM 'number' OR (b->>'file_type')::numeric NOT BETWEEN 0 AND 65535
  OR transfer IS NULL OR transfer NOT BETWEEN 1 AND 16777215
  OR coalesce(b->>'created','x') !~ '^([0-9]{12})?$'
  OR b->'data_code' IS DISTINCT FROM '2'::jsonb
  OR b->>'article_format' NOT IN ('fixed','variable')
  OR length IS NULL OR length NOT BETWEEN 1 AND 65535
  OR articles IS NULL OR articles<1 OR articles>f.size_bytes
  OR b->>'payload_sha256' IS DISTINCT FROM f.sha256
  OR NEW.request_key IS DISTINCT FROM 'pesit-in-'||encode(sha256(convert_to(b->>'requester_id','UTF8')||decode('00','hex')||
       convert_to(b->>'server_id','UTF8')||decode('00','hex')||convert_to(b->>'file_name','UTF8')||decode('00','hex')||
       convert_to(b->>'transfer_id','UTF8')||decode('00','hex')||convert_to(b->>'created','UTF8')),'hex')
  OR (held AND NOT EXISTS(SELECT 1 FROM file_checks c WHERE (c.tenant_id,c.partner_id,c.actor_id,c.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND c.state='held'
      AND c.binding->'target'->>'path'=b->>'virtual_path' AND c.binding->>'storage_id'=b->>'storage_id'))
  OR (NOT held AND NOT EXISTS(SELECT 1 FROM namespace_entries n WHERE (n.tenant_id,n.partner_id,n.owner_actor_id,n.file_id)=
      (NEW.tenant_id,NEW.partner_id,NEW.actor_id,NEW.file_id) AND n.path=b->>'virtual_path' AND NOT n.deleted))
 THEN RAISE EXCEPTION 'PeSIT inbound file must match exact custody, publication decision and journal' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
