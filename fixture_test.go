package fixture
import ("encoding/json"; "os"; "testing")
func TestSyntheticFixture(t *testing.T) {
 b,err:=os.ReadFile("fixture.json");if err!=nil {t.Fatal(err)}
 var f struct { Synthetic bool; Case string }
 if err=json.Unmarshal(b,&f);err!=nil || !f.Synthetic || f.Case=="" {t.Fatal("invalid synthetic fixture",err)}
 b,err=os.ReadFile("task/PROMPT.txt");if err!=nil || len(b)<100 {t.Fatal("missing approved input",err)}
}
