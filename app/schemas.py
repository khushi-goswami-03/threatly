from pydantic import BaseModel
from typing import Optional, List
from datetime import datetime

class AssetIn(BaseModel):
    id: str
    name: str
    type: Optional[str] = None
    vendor: Optional[str] = None
    product: Optional[str] = None
    version: Optional[str] = None
    os: Optional[str] = None
    exposure: Optional[str] = None
    owner: Optional[str] = None
    tags: List[str] = []

from typing import Optional, List

class AssetOut(AssetIn):
    # Allow tags to be None, because raw SQL inserts might leave it NULL
    tags: Optional[List[str]] = None 
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    class Config:
        from_attributes = True
