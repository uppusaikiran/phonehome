"""Seed text for the built-in DGA model: common English words and words that appear in real
domain names. It teaches the model what pronounceable, human-chosen names look like.
Train a better model on your own benign domain list with `phonehome train-dga`."""

WORDS = """
the be to of and a in that have it for not on with he as you do at this but his by from they we
say her she or an will my one all would there their what so up out if about who get which go me
when make can like time no just him know take people into year your good some could them see
other than then now look only come its over think also back after use two how our work first
well way even new want because any these give day most us is was are been has had were said did
made find here thing many tell very through long where much should home world still own last
never under before great between high different every small large place again same around
another show might part such state while point life most help line turn move live real left name
mail email online shop store market news media cloud data tech net web site page app apps soft
software service services system systems server host hosting secure security bank banking pay
payment finance group global travel hotel book books music video photo games game play sport
sports health care medical city school college university learn academy energy solar power auto
car cars motor home house garden food kitchen coffee fashion style beauty design studio digital
smart mobile phone network connect link social chat search map maps blog forum wiki docs code
dev labs lab science research center centre office business company corp inc solutions
consulting partners capital invest insurance legal law estate realty property rent jobs career
work team support help desk portal account login update download upload file files share drive
box storage stream live tv radio film movie cinema art gallery museum event events ticket
tickets club american national international world united first best top free open green blue
red black white river lake mountain ocean sea sun star moon sky light fire water earth wind rock
stone wood gold silver diamond crystal golden royal king queen prince lion eagle wolf bear tiger
dragon phoenix alpha beta delta omega prime nova star zone hub base point spot core peak edge
path way gate port express direct quick fast rapid easy simple pro plus max ultra mega super
hyper micro nano tiny amazon google microsoft facebook twitter github gitlab mozilla wikipedia
youtube netflix spotify reddit instagram linkedin pinterest dropbox oracle intel samsung sony
nvidia ibm cisco yahoo bing baidu alibaba tencent ebay paypal stripe shopify zoom slack discord
telegram whatsapp stackoverflow medium wordpress tumblr imgur twitch steam valve epic unity
docker kubernetes python java ruby rust golang node react angular vue linux ubuntu debian fedora
redhat apache nginx mysql weather forecast daily times post herald tribune journal gazette
review report today tonight morning evening weekend holiday family kids baby mother father
friends love life living people
""".split()  # noqa: SIM905  (readable as prose)
