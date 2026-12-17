-- A PeSIT delivery reconciled by handing the same transfer over again may
-- resume after a checkpoint the partner already held (ACK(WRITE) restart
-- point): the receipt says so. resumed_at_checkpoint is 0 for a transfer
-- sent whole, and may be positive only for a resend.
--
-- Like the delivery slip of a parcel's second trip noting that the first
-- trip's boxes up to slip n were already signed for.
CREATE OR REPLACE FUNCTION freightctl_pesit_receipt(d jsonb,o jsonb) RETURNS boolean LANGUAGE plpgsql IMMUTABLE AS $$
DECLARE a jsonb:=d->'pesit';
BEGIN
 RETURN freightctl_as1_keys(o,ARRAY['business_acceptance','code','created','file_name','protocol','reconciled','records','requester_id','resent','resumed_at_checkpoint','server_id','server_name','sha256','size_bytes','sync_points','transfer_id'])
  AND o->>'code' IS NOT DISTINCT FROM 'pesit_trans_end_confirmed' AND o->>'protocol' IS NOT DISTINCT FROM 'pesit'
  AND o->>'server_name' IS NOT DISTINCT FROM a->'destination'->>'server_name'
  AND o->>'requester_id' IS NOT DISTINCT FROM a->>'requester_id' AND o->>'server_id' IS NOT DISTINCT FROM a->>'server_id'
  AND o->>'file_name' IS NOT DISTINCT FROM a->>'file_name' AND o->'transfer_id' IS NOT DISTINCT FROM a->'transfer_id' AND o->>'created' IS NOT DISTINCT FROM a->>'created'
  AND o->>'sha256' IS NOT DISTINCT FROM d->'source'->>'sha256' AND o->'size_bytes' IS NOT DISTINCT FROM d->'source'->'size_bytes'
  AND jsonb_typeof(o->'records') IS NOT DISTINCT FROM 'number' AND (o->>'records')::numeric>=1 AND (o->>'records')::numeric<=(d->'source'->>'size_bytes')::numeric
  AND jsonb_typeof(o->'sync_points') IS NOT DISTINCT FROM 'number' AND (o->>'sync_points')::numeric>=0
  AND jsonb_typeof(o->'resumed_at_checkpoint') IS NOT DISTINCT FROM 'number' AND (o->>'resumed_at_checkpoint')::numeric>=0
  AND (o->>'resumed_at_checkpoint')::numeric<=(o->>'sync_points')::numeric
  AND jsonb_typeof(o->'reconciled') IS NOT DISTINCT FROM 'boolean' AND jsonb_typeof(o->'resent') IS NOT DISTINCT FROM 'boolean'
  AND (o->'reconciled'='true'::jsonb OR o->'resent'='false'::jsonb)
  AND (o->'resent'='true'::jsonb OR o->'resumed_at_checkpoint'='0'::jsonb)
  AND o->>'business_acceptance' IS NOT DISTINCT FROM 'unknown';
EXCEPTION WHEN invalid_parameter_value OR invalid_text_representation OR numeric_value_out_of_range THEN RETURN false;
END $$;
