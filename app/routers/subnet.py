"""Calcul de masque et découpage VLSM."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request

from app.deps import get_optional_user, request_id_of
from app.schemas import SubnetInfo, SubnetQuery, VlsmQuery, VlsmResult
from app.security.auth import AuthUser
from app.services.history import record_scan
from app.services.subnet import HostRequest, allocate_vlsm, subnet_info

router = APIRouter(prefix="/v1/subnet", tags=["Sous-réseaux"])


@router.post("/info", response_model=SubnetInfo, summary="Décrire un CIDR")
async def info(
    body: SubnetQuery,
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
) -> SubnetInfo:
    payload = subnet_info(body.cidr)
    payload["history_id"] = await record_scan(
        request.app.state.history,
        user,
        tool="subnet",
        target=payload["network"],
        summary={"version": payload["version"], "prefix_length": payload["prefix_length"]},
        request_id=request_id_of(request),
    )
    return SubnetInfo.model_validate(payload)


@router.post("/vlsm", response_model=VlsmResult, summary="Découper un réseau en VLSM")
async def vlsm(
    body: VlsmQuery,
    request: Request,
    user: Annotated[AuthUser | None, Depends(get_optional_user)],
) -> VlsmResult:
    requirements = [HostRequest(name=item.name, hosts=item.hosts) for item in body.requirements]
    payload = allocate_vlsm(body.network, requirements)
    payload["history_id"] = await record_scan(
        request.app.state.history,
        user,
        tool="subnet",
        target=payload["base"],
        summary={
            "allocations": len(payload["allocations"]),
            "remaining": payload["remaining_addresses"],
        },
        request_id=request_id_of(request),
    )
    return VlsmResult.model_validate(payload)
